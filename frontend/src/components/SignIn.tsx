import { useState } from "react";
import type { FormEvent } from "react";
import { Loader2, LockKeyhole } from "lucide-react";

import { AstraMark, Constellation } from "./AstraMark";
import { signIn } from "../lib/auth";
import type { User } from "../lib/auth";
import { ui } from "./ui";

/** Shown instead of the app on a deployment with sign-in turned on. */
export default function SignIn({ onSignedIn, notice }: { onSignedIn: (user: User) => void; notice?: string }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await signIn(username.trim(), password));
    } catch (err) {
      setError(
        err instanceof TypeError
          ? "ASTRA's server could not be reached. If it was idle, it may take up to a minute to wake up; try again."
          : err instanceof Error
            ? err.message
            : "Sign-in failed.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-canvas px-4 py-10">
      <Constellation className="pointer-events-none absolute inset-0 h-full w-full text-cyan-400/40" />
      <form
        onSubmit={submit}
        className="relative w-full max-w-sm rounded-2xl border border-slate-800 bg-surface p-7 shadow-[var(--shadow-lift)]"
      >
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/[0.08] text-cyan-300">
            <AstraMark size={22} />
          </div>
          <div>
            <div className="font-display text-lg font-extrabold tracking-[0.14em] text-white">ASTRA</div>
            <div className="text-[10.5px] uppercase tracking-[0.18em] text-slate-500">Risk decision intelligence</div>
          </div>
        </div>

        <h1 className="mt-7 text-xl font-semibold text-white">Sign in</h1>
        <p className="mt-1 text-xs leading-5 text-slate-500">
          Use the account your ASTRA admin created for you.
        </p>

        {notice && <div className={`mt-4 ${ui.success}`}>{notice}</div>}

        <label className="mt-5 block">
          <span className="text-[11px] font-medium text-slate-400">Username</span>
          <input
            autoFocus
            autoComplete="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            className={`${ui.input} mt-1.5`}
          />
        </label>
        <label className="mt-4 block">
          <span className="text-[11px] font-medium text-slate-400">Password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className={`${ui.input} mt-1.5`}
          />
        </label>

        {error && <div className={`mt-4 ${ui.error}`}>{error}</div>}

        <button
          type="submit"
          disabled={busy || !username.trim() || !password}
          className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-400 px-4 py-3 text-sm font-semibold text-[var(--on-brand)] transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {busy ? <Loader2 size={15} className="animate-spin" /> : <LockKeyhole size={15} />}
          {busy ? "Signing in…" : "Sign in"}
        </button>

        <p className="mt-5 text-center text-[11px] leading-5 text-slate-500">
          No account? Ask your ASTRA admin to add you.
        </p>
      </form>
    </div>
  );
}
