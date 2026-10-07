interface StatusPillProps {
  status: "online" | "warning" | "offline";
  label?: string;
}

export default function StatusPill({
  status,
  label,
}: StatusPillProps) {
  const styles = {
    online:
      "border-emerald-500/20 bg-emerald-500/10 text-emerald-400",
    warning:
      "border-amber-500/20 bg-amber-500/10 text-amber-400",
    offline:
      "border-red-500/20 bg-red-500/10 text-red-400",
  };

  const dot = {
    online: "bg-emerald-400",
    warning: "bg-amber-400",
    offline: "bg-red-400",
  };

  const defaultLabels = {
    online: "Operational",
    warning: "Degraded",
    offline: "Offline",
  };

  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-xs font-medium ${styles[status]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dot[status]}`} />
      {label ?? defaultLabels[status]}
    </span>
  );
}
