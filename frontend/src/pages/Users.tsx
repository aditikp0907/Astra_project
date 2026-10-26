import { useState } from "react";
import type { FormEvent } from "react";
import { Building2, KeyRound, ShieldCheck, UserPlus, Users as UsersIcon } from "lucide-react";

import PageContainer from "../components/PageContainer";
import { useToast } from "../components/Toast";
import { ui } from "../components/ui";
import { useAsyncData } from "../hooks/useAsyncData";
import { createUser, getUser, listUsers, updateUser } from "../lib/auth";
import type { Role, User } from "../lib/auth";

const ROLES: { role: Role; label: string; hint: string }[] = [
  { role: "analyst", label: "Analyst", hint: "Uploads reports, reviews findings, records decisions" },
  { role: "viewer", label: "Viewer", hint: "Sees everything, changes nothing" },
  { role: "admin", label: "Admin", hint: "Everything, plus managing users" },
];

/** Admins add people, set what they can do, reset passwords and disable accounts. */
export default function Users() {
  const toast = useToast();
  const [version, setVersion] = useState(0);
  const { data, error, loading } = useAsyncData(() => listUsers(), [version], "Users could not be loaded");
  const users = data?.users ?? [];
  const organisations = data?.organisations ?? [];
  const me = getUser();
  const reload = () => setVersion((value) => value + 1);

  const change = async (user: User, changes: Parameters<typeof updateUser>[1], message: string) => {
    try {
      await updateUser(user.id, changes);
      toast({ tone: "success", title: message });
      reload();
    } catch (err) {
      toast({ tone: "warning", title: err instanceof Error ? err.message : "The change failed." });
    }
  };

  return (
    <PageContainer
      eyebrow="System"
      icon={<UsersIcon size={13} />}
      title="Users"
      description="Who can sign in to this ASTRA, and what they can do. Every upload, review and decision is recorded under the signed-in person's name."
    >
      <div className="grid gap-6 xl:grid-cols-[1fr_380px]">
        <section className={ui.panel}>
          <div className={ui.panelHeader}>
            <div className={ui.eyebrow}>
              <ShieldCheck size={13} />
              Accounts
            </div>
            <h2 className={ui.sectionTitle}>{users.length} account{users.length === 1 ? "" : "s"}</h2>
          </div>
          {error ? (
            <div className="p-6 text-xs text-red-300">{error}</div>
          ) : loading && !data ? (
            <div className="p-6 text-xs text-slate-500">Loading…</div>
          ) : (
            <div className="divide-y divide-slate-800">
              {users.map((user) => (
                <UserRow key={user.id} user={user} isMe={user.id === me?.id} organisations={organisations} onChange={change} />
              ))}
            </div>
          )}
        </section>

        <AddUser onAdded={reload} organisations={organisations} />
      </div>
    </PageContainer>
  );
}

function UserRow({
  user,
  isMe,
  organisations,
  onChange,
}: {
  user: User;
  isMe: boolean;
  organisations: string[];
  onChange: (user: User, changes: Parameters<typeof updateUser>[1], message: string) => Promise<void>;
}) {
  const [resetting, setResetting] = useState(false);
  const [password, setPassword] = useState("");
  const [editingSpaces, setEditingSpaces] = useState(false);
  const [spaces, setSpaces] = useState<string[]>(user.workspaces ?? []);
  const assigned = user.workspaces ?? [];

  return (
    <div className={`px-6 py-4 ${user.disabled ? "opacity-60" : ""}`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-sm font-medium text-slate-200">
            {user.display_name}
            {isMe && <span className="ml-2 text-[10.5px] text-cyan-300">you</span>}
            {user.disabled && <span className="ml-2 text-[10.5px] text-red-300">disabled</span>}
          </div>
          <div className="text-[11px] text-slate-500">
            {user.username} · last sign-in{" "}
            {user.last_login_at ? new Date(user.last_login_at).toLocaleString() : "never"}
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
            <Building2 size={11} className="text-slate-500" />
            {user.role === "admin" ? (
              <span className="text-slate-400">All workspaces (admin)</span>
            ) : assigned.length === 0 ? (
              <span className="text-slate-400">All workspaces</span>
            ) : (
              assigned.map((name) => (
                <span key={name} className="rounded border border-slate-700 px-1.5 py-0.5 text-slate-300">
                  {name}
                </span>
              ))
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={user.role}
            onChange={(event) =>
              void onChange(user, { role: event.target.value as Role }, `${user.display_name} is now ${event.target.value}`)
            }
            className="h-8 rounded-lg border border-slate-800 bg-field px-2 text-xs text-slate-300"
            aria-label={`Role of ${user.display_name}`}
          >
            {ROLES.map((item) => (
              <option key={item.role} value={item.role}>
                {item.label}
              </option>
            ))}
          </select>
          {user.role !== "admin" && (
            <button
              type="button"
              onClick={() => {
                setSpaces(assigned);
                setEditingSpaces((value) => !value);
              }}
              className="flex h-8 items-center gap-1.5 rounded-lg border border-slate-800 px-2.5 text-[11px] text-slate-400 hover:text-slate-200"
            >
              <Building2 size={12} />
              Workspaces
            </button>
          )}
          <button
            type="button"
            onClick={() => setResetting((value) => !value)}
            className="flex h-8 items-center gap-1.5 rounded-lg border border-slate-800 px-2.5 text-[11px] text-slate-400 hover:text-slate-200"
          >
            <KeyRound size={12} />
            Reset password
          </button>
          {!isMe && (
            <button
              type="button"
              onClick={() =>
                void onChange(
                  user,
                  { disabled: !user.disabled },
                  user.disabled ? `${user.display_name} can sign in again` : `${user.display_name} is disabled`,
                )
              }
              className="h-8 rounded-lg border border-slate-800 px-2.5 text-[11px] text-slate-400 hover:border-red-400/30 hover:text-red-300"
            >
              {user.disabled ? "Enable" : "Disable"}
            </button>
          )}
        </div>
      </div>
      {editingSpaces && (
        <div className={`${ui.inset} mt-3 space-y-3 p-4`}>
          <WorkspacePicker organisations={organisations} value={spaces} onChange={setSpaces} />
          <div className="flex gap-2">
            <button
              type="button"
              className={ui.buttonPrimary}
              onClick={() =>
                void onChange(
                  user,
                  { workspaces: spaces },
                  spaces.length
                    ? `${user.display_name} now sees ${spaces.length} workspace${spaces.length === 1 ? "" : "s"}`
                    : `${user.display_name} now sees every workspace`,
                ).then(() => setEditingSpaces(false))
              }
            >
              Save workspaces
            </button>
            <button type="button" className={ui.buttonSecondary} onClick={() => setEditingSpaces(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {resetting && (
        <form
          className="mt-3 flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void onChange(user, { password }, `New password set for ${user.display_name}`).then(() => {
              setPassword("");
              setResetting(false);
            });
          }}
        >
          <input
            type="password"
            autoComplete="new-password"
            placeholder="New password (10+ characters)"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className={`${ui.input} max-w-xs`}
          />
          <button type="submit" disabled={password.length < 10} className={ui.buttonPrimary}>
            Set password
          </button>
        </form>
      )}
    </div>
  );
}

function AddUser({ onAdded, organisations }: { onAdded: () => void; organisations: string[] }) {
  const toast = useToast();
  const [form, setForm] = useState({ username: "", display_name: "", password: "", role: "analyst" as Role });
  const [spaces, setSpaces] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (field: keyof typeof form, value: string) => setForm((current) => ({ ...current, [field]: value }));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const user = await createUser({
        ...form,
        username: form.username.trim().toLowerCase(),
        workspaces: form.role === "admin" ? [] : spaces,
      });
      toast({ tone: "success", title: `${user.display_name} can now sign in as ${user.username}` });
      setForm({ username: "", display_name: "", password: "", role: "analyst" });
      setSpaces([]);
      onAdded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The user could not be created.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className={`h-fit ${ui.panel}`}>
      <div className={ui.panelHeader}>
        <div className={ui.eyebrow}>
          <UserPlus size={13} />
          Add a user
        </div>
        <h2 className={ui.sectionTitle}>Give someone access</h2>
        <p className={ui.sectionDescription}>Share the username and password with them privately.</p>
      </div>
      <div className="space-y-4 p-6">
        {(
          [
            ["display_name", "Full name", "Aditi Patil", "text"],
            ["username", "Username", "aditi", "text"],
            ["password", "Temporary password", "10+ characters", "password"],
          ] as const
        ).map(([field, label, placeholder, type]) => (
          <label key={field} className="block">
            <span className="text-[11px] font-medium text-slate-400">{label}</span>
            <input
              type={type}
              autoComplete={type === "password" ? "new-password" : "off"}
              value={form[field]}
              placeholder={placeholder}
              onChange={(event) => set(field, event.target.value)}
              className={`${ui.input} mt-1.5`}
            />
          </label>
        ))}
        <fieldset>
          <legend className="text-[11px] font-medium text-slate-400">Role</legend>
          <div className="mt-1.5 space-y-1.5">
            {ROLES.map((item) => (
              <label
                key={item.role}
                className={`flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2 text-xs ${
                  form.role === item.role ? "border-cyan-400/30 bg-cyan-400/[0.05]" : "border-slate-800"
                }`}
              >
                <input
                  type="radio"
                  name="role"
                  checked={form.role === item.role}
                  onChange={() => set("role", item.role)}
                  className="mt-0.5 accent-cyan-400"
                />
                <span>
                  <span className="font-medium text-slate-200">{item.label}</span>
                  <span className="block text-[11px] text-slate-500">{item.hint}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        {form.role !== "admin" && (
          <fieldset>
            <legend className="text-[11px] font-medium text-slate-400">Workspaces</legend>
            <div className="mt-1.5">
              <WorkspacePicker organisations={organisations} value={spaces} onChange={setSpaces} />
            </div>
          </fieldset>
        )}
        {error && <div className={ui.error}>{error}</div>}
        <button
          type="submit"
          disabled={busy || !form.username.trim() || !form.display_name.trim() || form.password.length < 10}
          className={`${ui.buttonPrimary} w-full`}
        >
          <UserPlus size={13} />
          {busy ? "Adding…" : "Add user"}
        </button>
      </div>
    </form>
  );
}

/** Choose the organisations a user may see. None chosen means every workspace. */
function WorkspacePicker({
  organisations,
  value,
  onChange,
}: {
  organisations: string[];
  value: string[];
  onChange: (next: string[]) => void;
}) {
  const [extra, setExtra] = useState("");
  const options = [...new Set([...organisations, ...value])].sort((a, b) => a.localeCompare(b));
  const has = (name: string) => value.some((v) => v.toLowerCase() === name.toLowerCase());
  const toggle = (name: string) =>
    onChange(has(name) ? value.filter((v) => v.toLowerCase() !== name.toLowerCase()) : [...value, name]);
  const add = () => {
    const name = extra.trim();
    if (name && !has(name)) onChange([...value, name]);
    setExtra("");
  };

  return (
    <div className="space-y-2 text-xs">
      <p className="text-[11px] leading-4 text-slate-500">
        Tick the organisations this person works on. They will see only the reports and findings of those
        organisations. Leave everything unticked to let them see every workspace.
      </p>
      {options.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {options.map((name) => (
            <label
              key={name}
              className={`flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1.5 ${
                has(name) ? "border-cyan-400/40 bg-cyan-400/[0.06] text-cyan-200" : "border-slate-800 text-slate-400"
              }`}
            >
              <input type="checkbox" checked={has(name)} onChange={() => toggle(name)} className="accent-cyan-400" />
              {name}
            </label>
          ))}
        </div>
      ) : (
        <p className="text-[11px] text-slate-600">No organisations yet. Type one below.</p>
      )}
      <div className="flex gap-2">
        <input
          value={extra}
          onChange={(event) => setExtra(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              add();
            }
          }}
          placeholder="Add an organisation by name"
          className={`${ui.input} h-9 py-1.5`}
          maxLength={200}
        />
        <button type="button" onClick={add} className={`${ui.buttonSecondary} h-9 py-1.5`} disabled={!extra.trim()}>
          Add
        </button>
      </div>
    </div>
  );
}
