import { API_ORIGIN } from "./api";
import { recordRequest } from "./debug";

/**
 * Sign-in for a deployed ASTRA (the backend's ASTRA_AUTH=on).
 *
 * The session token is kept in localStorage and attached to every request
 * to the ASTRA API by a fetch wrapper, so the existing pages need no
 * changes. A 401 from the API means the session ended: the app returns to
 * the sign-in page. On a local install sign-in is off and none of this
 * applies.
 */

export type Role = "admin" | "analyst" | "viewer";

export interface User {
  id: number;
  username: string;
  display_name: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
  /** Organisations this user may see; empty means every workspace. */
  workspaces?: string[];
  /** From /api/auth/me: true when the user sees every workspace. */
  all_workspaces?: boolean;
}

const TOKEN_KEY = "astra-session";
const SIGNED_OUT_EVENT = "astra:signed-out";

let currentUser: User | null = null;

export function getUser(): User | null {
  return currentUser;
}

export function setUser(user: User | null) {
  currentUser = user;
}

function readToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

function writeToken(token: string | null) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Storage blocked: the session lasts until the page is reloaded.
  }
  memoryToken = token;
}

let memoryToken: string | null = readToken();

const isApiRequest = (url: string) => url.startsWith(API_ORIGIN) || url.startsWith("/api/");

/** Attach the session token to ASTRA API calls; report expired sessions. */
export function installAuthFetch() {
  const original = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!isApiRequest(url)) return original(input, init);

    // Debug mode: time every ASTRA API call made by this browser.
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const started = performance.now();
    if (!memoryToken) {
      try {
        const response = await original(input, init);
        recordRequest(method, url, response.status, performance.now() - started);
        return response;
      } catch (error) {
        recordRequest(method, url, null, performance.now() - started);
        throw error;
      }
    }

    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (!headers.has("Authorization")) headers.set("Authorization", `Bearer ${memoryToken}`);
    let response: Response;
    try {
      response = await original(input, { ...init, headers });
    } catch (error) {
      recordRequest(method, url, null, performance.now() - started);
      throw error;
    }
    recordRequest(method, url, response.status, performance.now() - started);

    if (response.status === 401 && !url.includes("/api/auth/login")) {
      writeToken(null);
      currentUser = null;
      window.dispatchEvent(new Event(SIGNED_OUT_EVENT));
    }
    return response;
  };
}

export function onSignedOut(handler: () => void): () => void {
  window.addEventListener(SIGNED_OUT_EVENT, handler);
  return () => window.removeEventListener(SIGNED_OUT_EVENT, handler);
}

async function json<T>(response: Response, fallback: string): Promise<T> {
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body?.detail;
    throw new Error(typeof detail === "string" ? detail : detail?.message ?? fallback);
  }
  return body as T;
}

export async function authEnabled(): Promise<boolean> {
  const response = await fetch(`${API_ORIGIN}/api/auth/config`);
  const body = await json<{ auth_enabled: boolean }>(response, "ASTRA could not be reached.");
  return body.auth_enabled;
}

/** The signed-in user, or null when there is no valid session. */
export async function restoreSession(): Promise<User | null> {
  if (!memoryToken) return null;
  const response = await fetch(`${API_ORIGIN}/api/auth/me`);
  if (response.status === 401) return null;
  const body = await json<{ user: User | null }>(response, "Could not check your session.");
  currentUser = body.user;
  return body.user;
}

export async function signIn(username: string, password: string): Promise<User> {
  const response = await fetch(`${API_ORIGIN}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const body = await json<{ token: string; user: User }>(response, "Sign-in failed.");
  writeToken(body.token);
  currentUser = body.user;
  return body.user;
}

export async function signOut() {
  try {
    await fetch(`${API_ORIGIN}/api/auth/logout`, { method: "POST" });
  } finally {
    writeToken(null);
    currentUser = null;
    window.dispatchEvent(new Event(SIGNED_OUT_EVENT));
  }
}

export async function changePassword(currentPassword: string, newPassword: string) {
  const response = await fetch(`${API_ORIGIN}/api/auth/password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
  await json(response, "The password could not be changed.");
}

// ---- User management (admins) ----

export async function listUsers(): Promise<{ users: User[]; organisations: string[] }> {
  const response = await fetch(`${API_ORIGIN}/api/users`);
  const body = await json<{ users: User[]; organisations?: string[] }>(response, "Users could not be loaded.");
  return { users: body.users, organisations: body.organisations ?? [] };
}

export async function createUser(user: {
  username: string;
  display_name: string;
  password: string;
  role: Role;
  workspaces?: string[];
}): Promise<User> {
  const response = await fetch(`${API_ORIGIN}/api/users`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(user),
  });
  return (await json<{ user: User }>(response, "The user could not be created.")).user;
}

export async function updateUser(
  id: number,
  changes: Partial<{ display_name: string; role: Role; disabled: boolean; password: string; workspaces: string[] }>,
): Promise<User> {
  const response = await fetch(`${API_ORIGIN}/api/users/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(changes),
  });
  return (await json<{ user: User }>(response, "The user could not be updated.")).user;
}
