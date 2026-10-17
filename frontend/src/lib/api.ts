/**
 * Where the ASTRA API lives. One place, overridable with VITE_API_URL.
 *
 * 127.0.0.1 rather than "localhost": on Windows "localhost" may resolve to
 * IPv6 ::1 first while uvicorn listens on IPv4, which makes requests slow
 * or fail.
 */
export const API_ORIGIN: string =
  (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, "") ??
  "http://127.0.0.1:8000";

/** Read a FastAPI error body into one readable message. */
export async function errorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    const detail = body.detail;
    if (typeof detail === "string") return detail;
    if (detail && typeof detail === "object" && "message" in detail) {
      return String((detail as { message: unknown }).message);
    }
  } catch {
    // Not JSON; use the fallback.
  }
  return `${fallback} (HTTP ${response.status})`;
}

/** JSON request against the ASTRA API with readable errors. */
export async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_ORIGIN}${path}`, {
      ...init,
      headers: init?.body
        ? { "Content-Type": "application/json", ...init.headers }
        : init?.headers,
    });
  } catch {
    throw new Error("Unable to reach the ASTRA backend. Make sure the API server is running.");
  }
  if (!response.ok) {
    throw new Error(await errorMessage(response, "ASTRA API error"));
  }
  return (await response.json()) as T;
}
