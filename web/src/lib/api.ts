export class ApiError extends Error {
  status: number;
  code?: string;
  detail?: string;
  extra: Record<string, unknown>;

  constructor(status: number, message: string, code?: string, detail?: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.extra = extra;
  }
}

let csrfToken: string | null = null;
const unauthorizedListeners = new Set<() => void>();

export function setCSRFToken(token: string | null): void {
  csrfToken = token;
}

export function getCSRFToken(): string | null {
  return csrfToken;
}

export function onUnauthorized(fn: () => void): () => void {
  unauthorizedListeners.add(fn);
  return () => unauthorizedListeners.delete(fn);
}

export function notifyUnauthorized(): void {
  for (const fn of unauthorizedListeners) fn();
}

export interface APIRequestInit extends RequestInit {
  draftRevision?: number;
}

export async function api<T>(path: string, init: APIRequestInit = {}): Promise<T> {
  const { draftRevision, ...rest } = init;
  const method = (rest.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = {};
  if (rest.headers) {
    if (rest.headers instanceof Headers) {
      rest.headers.forEach((v, k) => {
        headers[k] = v;
      });
    } else if (Array.isArray(rest.headers)) {
      for (const [k, v] of rest.headers) headers[k] = v;
    } else {
      Object.assign(headers, rest.headers);
    }
  }
  if (rest.body != null && !headers["Content-Type"] && !(rest.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
  }
  if (draftRevision !== undefined) headers["X-Draft-Revision"] = String(draftRevision);
  if (csrfToken && !["GET", "HEAD", "OPTIONS"].includes(method)) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let res: Response;
  try {
    res = await fetch(path, { ...rest, headers, credentials: "include" });
  } catch (err) {
    throw new ApiError(0, "Tidak dapat terhubung ke server", "network_error", String(err));
  }

  const contentType = res.headers?.get?.("content-type") ?? "";
  const isJson = contentType.includes("json");
  let payload: any = null;
  if (res.status !== 204) {
    if (isJson) {
      payload = await res.json().catch(() => null);
    } else {
      const text = await res.text().catch(() => "");
      payload = text ? { detail: text } : null;
    }
  }

  if (!res.ok) {
    if (res.status === 401 && path !== "/api/login" && path !== "/api/login/2fa") {
      csrfToken = null;
      notifyUnauthorized();
    }
    const code = payload?.code as string | undefined;
    const detail = (payload?.detail as string | undefined) ?? payload?.title ?? `Permintaan gagal (${res.status})`;
    const { type: _t, title: _ti, status: _s, code: _c, detail: _d, ...extra } = payload ?? {};
    throw new ApiError(res.status, detail, code, detail, extra);
  }

  if (payload && typeof payload === "object" && "data" in payload) {
    return payload.data as T;
  }
  return payload as T;
}
