import { useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { ChevronDown, KeyRound, LogOut, Users as UsersIcon } from "lucide-react";

import { changePassword, signOut } from "../lib/auth";
import type { User } from "../lib/auth";
import { ui } from "./ui";

const ROLE_LABELS = { admin: "Admin", analyst: "Analyst", viewer: "Viewer (read-only)" } as const;

/** Signed-in user, with sign-out, password change and (admins) user management. */
export default function UserMenu({ user, onManageUsers }: { user: User; onManageUsers: () => void }) {
  const [open, setOpen] = useState(false);
  const [changing, setChanging] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => {
      if (!ref.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  const initials = user.display_name
    .split(/\s+/)
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex h-8 items-center gap-2 rounded-lg border border-slate-800 pl-1 pr-2 text-[11px] text-slate-300 transition hover:border-slate-700"
        aria-expanded={open}
        aria-label="Account"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded-md bg-cyan-400/15 text-[10px] font-bold text-cyan-300">
          {initials}
        </span>
        <span className="hidden max-w-[120px] truncate md:inline">{user.display_name}</span>
        <ChevronDown size={12} className="text-slate-500" />
      </button>

      {open && (
        <div className="animate-pop absolute right-0 top-10 z-50 w-64 rounded-xl border border-slate-800 bg-surface p-2 shadow-[var(--shadow-lift)]">
          <div className="border-b border-slate-800 px-3 pb-3 pt-2">
            <div className="text-sm font-semibold text-white">{user.display_name}</div>
            <div className="text-[11px] text-slate-500">
              {user.username} · {ROLE_LABELS[user.role]}
            </div>
          </div>
          {user.role === "admin" && (
            <MenuItem
              icon={<UsersIcon size={14} />}
              onClick={() => {
                setOpen(false);
                onManageUsers();
              }}
            >
              Manage users
            </MenuItem>
          )}
          <MenuItem
            icon={<KeyRound size={14} />}
            onClick={() => {
              setOpen(false);
              setChanging(true);
            }}
          >
            Change password
          </MenuItem>
          <MenuItem icon={<LogOut size={14} />} onClick={() => void signOut()}>
            Sign out
          </MenuItem>
        </div>
      )}

      {changing && <ChangePassword onClose={() => setChanging(false)} />}
    </div>
  );
}

function MenuItem({ icon, onClick, children }: { icon: ReactNode; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs text-slate-300 transition hover:bg-white/[0.04]"
    >
      <span className="text-slate-500">{icon}</span>
      {children}
    </button>
  );
}

function ChangePassword({ onClose }: { onClose: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (next !== repeat) {
      setError("The new passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await changePassword(current, next);
      // Changing the password ends every session, including this one.
      await signOut();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The password could not be changed.");
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/40 px-4" role="dialog" aria-modal="true">
      <form onSubmit={submit} className="w-full max-w-sm rounded-2xl border border-slate-800 bg-surface p-6 shadow-[var(--shadow-lift)]">
        <h2 className="text-lg font-semibold text-white">Change password</h2>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          At least 10 characters. You will be asked to sign in again.
        </p>
        {[
          ["Current password", current, setCurrent, "current-password"],
          ["New password", next, setNext, "new-password"],
          ["Repeat new password", repeat, setRepeat, "new-password"],
        ].map(([label, value, setter, complete]) => (
          <label key={label as string} className="mt-4 block">
            <span className="text-[11px] font-medium text-slate-400">{label as string}</span>
            <input
              type="password"
              autoComplete={complete as string}
              value={value as string}
              onChange={(event) => (setter as (v: string) => void)(event.target.value)}
              className={`${ui.input} mt-1.5`}
            />
          </label>
        ))}
        {error && <div className={`mt-4 ${ui.error}`}>{error}</div>}
        <div className="mt-6 flex gap-2">
          <button type="button" onClick={onClose} className={`${ui.buttonSecondary} flex-1`}>
            Cancel
          </button>
          <button type="submit" disabled={busy || !current || next.length < 10} className={`${ui.buttonPrimary} flex-1`}>
            {busy ? "Saving…" : "Change"}
          </button>
        </div>
      </form>
    </div>
  );
}
