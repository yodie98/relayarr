export interface SessionInfo {
  authenticated: boolean;
  setup_required?: boolean;
  principal: string | null;
  methods: {
    password: boolean;
    password_disabled?: boolean;
    password_recovery_override?: boolean;
    oidc: { issuer: string; client_id: string; audience: string; provider?: string; auto_redirect?: boolean } | null;
    forwardauth: boolean;
    admin_key: boolean;
  };
  notifications_configured: boolean;
}

export interface SearchHit {
  id: number;
  name: string;
  detail: string;
}

export const ACTIVITY_PAGE_SIZE_KEY = "relayarr_activity_page_size";
export const ACTIVITY_PAGE_SIZE_OPTIONS = [25, 50, 100, 250] as const;

export function readSavedActivityPageSize(): number {
  try {
    const raw = Number(localStorage.getItem(ACTIVITY_PAGE_SIZE_KEY));
    if ((ACTIVITY_PAGE_SIZE_OPTIONS as readonly number[]).includes(raw)) return raw;
  } catch {
    /* ignore */
  }
  return 50;
}

const TOKEN_KEY = "relayarr_oidc_access_token";
const READ_CACHE = new Map<string, { at: number; data: unknown }>();
const READ_CACHE_MAX = 64;

function cacheGet<T>(path: string): T | null {
  const hit = READ_CACHE.get(path);
  return hit ? (hit.data as T) : null;
}

function cacheSet(path: string, data: unknown) {
  if (READ_CACHE.size >= READ_CACHE_MAX && !READ_CACHE.has(path)) {
    const oldest = READ_CACHE.keys().next().value;
    if (oldest !== undefined) READ_CACHE.delete(oldest);
  }
  READ_CACHE.set(path, { at: Date.now(), data });
}

export function clearApiCache() {
  READ_CACHE.clear();
}

function auditPath(
  kind?: string,
  limit = 100,
  filters?: { method?: string; caller?: string; q?: string; offset?: number; since?: number; until?: number; upgraded?: boolean },
): string {
  const params = new URLSearchParams({ limit: String(limit) });
  if (kind) params.set("kind", kind);
  if (filters?.method) params.set("method", filters.method);
  if (filters?.caller) params.set("caller", filters.caller);
  if (filters?.q) params.set("q", filters.q);
  if (filters?.offset) params.set("offset", String(filters.offset));
  if (filters?.since) params.set("since", String(filters.since));
  if (filters?.until) params.set("until", String(filters.until));
  if (filters?.upgraded !== undefined) params.set("upgraded", filters.upgraded ? "1" : "0");
  return `/admin/api/audit?${params.toString()}`;
}

export function getOidcToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setOidcToken(token: string | null) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  const token = getOidcToken();
  if (token && !headers["Authorization"]) headers["Authorization"] = `Bearer ${token}`;
  if (init.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { credentials: "include", ...init, headers });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    if (res.status === 401 && token) {
      setOidcToken(null);
      clearApiCache();
      window.dispatchEvent(new Event("relayarr:auth-expired"));
    }
    const msg = (data as { error?: string; message?: string })?.error || (data as { message?: string })?.message || res.statusText;
    throw new Error(`${res.status}: ${msg}`);
  }
  if (method === "GET") {
    cacheSet(path, data);
  } else {
    clearApiCache();
  }
  return data as T;
}

export const api = {
  session: () => request<SessionInfo>("/admin/api/auth/session"),
  setup: (password: string, setup_token: string) =>
    request("/admin/api/auth/setup", { method: "POST", body: JSON.stringify({ password, setup_token }) }),
  login: (password: string) =>
    request("/admin/api/auth/login", { method: "POST", body: JSON.stringify({ password }) }),
  logout: async () => {
    setOidcToken(null);
    clearApiCache();
    try {
      await request("/admin/api/auth/logout", { method: "POST" });
    } catch {
      /* already logged out */
    }
  },
  peek: {
    status: () => cacheGet<any>("/admin/api/status"),
    setupCheck: () => cacheGet<any>("/admin/api/setup-check"),
    settings: () => cacheGet<any>("/admin/api/settings"),
    apiKeys: () => cacheGet<any>("/admin/api/api-keys"),
    actions: (service: string) => cacheGet<any>(`/admin/api/actions?service=${encodeURIComponent(service)}`),
    rules: (service?: string) => {
      if (!service) return cacheGet<any>("/admin/api/rules");
      const exact = cacheGet<any>(`/admin/api/rules?service=${service}`);
      if (exact) return exact;
      const all = cacheGet<any>("/admin/api/rules");
      if (!all || !Array.isArray(all.rules)) return null;
      return { ...all, rules: all.rules.filter((r: any) => r?.service === service) };
    },
    profiles: (service: string) => cacheGet<any>(`/admin/api/profiles?service=${service}`),
    libraryTags: (service: string) => cacheGet<any>(`/admin/api/library/tags?service=${service}`),
    audit: (
      kind?: string,
      limit = 100,
      filters?: { method?: string; caller?: string; q?: string; offset?: number; since?: number; until?: number; upgraded?: boolean },
    ) => cacheGet<any>(auditPath(kind, limit, filters)),
  },
  status: () => request<any>("/admin/api/status"),
  setupCheck: () => request<any>("/admin/api/setup-check"),
  audit: (
    kind?: string,
    limit = 100,
    filters?: { method?: string; caller?: string; q?: string; offset?: number; since?: number; until?: number; upgraded?: boolean },
  ) => request<any>(auditPath(kind, limit, filters)),
  testNotify: (channel?: string) =>
    request<any>("/admin/api/notifications/test", { method: "POST", body: JSON.stringify(channel ? { channel } : {}) }),
  seerrKey: (service: string) => request<any>("/admin/api/settings/seerr-key", { method: "POST", body: JSON.stringify({ service }) }),
  seerrServers: (override?: { url?: string; api_key?: string }) =>
    override?.url || override?.api_key
      ? request<any>("/admin/api/seerr/servers", { method: "POST", body: JSON.stringify(override) })
      : request<any>("/admin/api/seerr/servers"),
  seerrAutoConfigure: (services?: string[]) =>
    request<any>("/admin/api/seerr/auto-configure", {
      method: "POST",
      body: JSON.stringify(services && services.length ? { services } : {}),
    }),
  seerrRollKey: (service: string) =>
    request<any>("/admin/api/seerr/roll-key", { method: "POST", body: JSON.stringify({ service }) }),
  apiKeys: () => request<any>("/admin/api/api-keys"),
  createApiKey: (body: unknown) => request<any>("/admin/api/api-keys", { method: "POST", body: JSON.stringify(body) }),
  revokeApiKey: (id: string) => request<any>(`/admin/api/api-keys/${id}`, { method: "DELETE" }),
  rotateApiKey: (id: string) => request<any>(`/admin/api/api-keys/${id}/rotate`, { method: "POST", body: "{}" }),
  profiles: (service: string) => request<any>(`/admin/api/profiles?service=${service}`),
  rules: (service?: string) => request<any>(service ? `/admin/api/rules?service=${service}` : "/admin/api/rules"),
  rootFolders: (service: string) => request<any>(`/admin/api/root-folders?service=${service}`),
  createRule: (rule: unknown) => request<any>("/admin/api/rules", { method: "POST", body: JSON.stringify(rule) }),
  updateRule: (id: string, rule: unknown) =>
    request<any>(`/admin/api/rules/${id}`, { method: "PUT", body: JSON.stringify(rule) }),
  deleteRule: (id: string) => request<any>(`/admin/api/rules/${id}`, { method: "DELETE" }),
  saveRules: (service: string, rules: unknown) =>
    request<any>(`/admin/api/rules?service=${service}`, { method: "PUT", body: JSON.stringify({ rules }) }),
  preview: (body: unknown) =>
    request<any>("/admin/api/rules/preview", { method: "POST", body: JSON.stringify(body) }),
  libraryTags: (service: string) => request<any>(`/admin/api/library/tags?service=${encodeURIComponent(service)}`),
  libraryPreview: (body: unknown) =>
    request<any>("/admin/api/library/preview", { method: "POST", body: JSON.stringify(body) }),
  libraryApply: (body: unknown) =>
    request<any>("/admin/api/library/apply", { method: "POST", body: JSON.stringify(body) }),
  settings: () => request<any>("/admin/api/settings"),
  saveSettings: (patch: unknown) =>
    request<any>("/admin/api/settings", { method: "PUT", body: JSON.stringify(patch) }),
  actions: (service: string) => request<any>(`/admin/api/actions?service=${encodeURIComponent(service)}`),
  saveActions: (service: string, body: unknown) =>
    request<any>(`/admin/api/actions/${encodeURIComponent(service)}`, { method: "PUT", body: JSON.stringify(body) }),
  testService: (body: unknown) =>
    request<any>("/admin/api/settings/test", { method: "POST", body: JSON.stringify(body) }),
  restart: () => request<any>("/admin/api/system/restart", { method: "POST" }),
  changePassword: (current_password: string, new_password: string) =>
    request<any>("/admin/api/settings/password", { method: "POST", body: JSON.stringify({ current_password, new_password }) }),
  searchPerson: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/person?q=${encodeURIComponent(q)}`)).results || [],
  searchCompany: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/company?q=${encodeURIComponent(q)}`)).results || [],
  searchSeries: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/series?q=${encodeURIComponent(q)}`)).results || [],
  searchMovie: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/movie?q=${encodeURIComponent(q)}`)).results || [],
};

export function fmtTs(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

export function fmtRelativeTs(ts: number | null | undefined): string {
  if (!ts) return "—";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 60) return "Just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)}d ago`;
  return new Date(ts * 1000).toLocaleDateString();
}
