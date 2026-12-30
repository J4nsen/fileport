// Typed client for the admin API.

export type ShareKind = "download" | "drop";
export type ShareStatus = "active" | "expired" | "exhausted" | "revoked";

/** A way to reach a share besides its web page, e.g. WebDAV. */
export interface DeliveryOffer {
  kind: string;
  /** The kinds of shares it can be switched on for. */
  share_kinds: ShareKind[];
}

export interface Me {
  subject: string;
  name: string;
  email: string;
  public_url: string;
  upload_max_file_bytes: number;
  /** What this server can switch on for a share. */
  deliveries: DeliveryOffer[];
  version: string;
}

export interface Mount {
  name: string;
  kind: string;
  writable: boolean;
}

export interface Entry {
  name: string;
  kind: "file" | "dir";
  size: number;
  modified: number | null;
}

export interface Listing {
  mount: string;
  writable: boolean;
  path: string;
  entries: Entry[];
}

export interface Share {
  id: string;
  kind: ShareKind;
  status: ShareStatus;
  mount: string;
  path: string;
  is_dir: boolean;
  label: string;
  has_password: boolean;
  expires_at: number | null;
  max_downloads: number | null;
  download_count: number;
  drop_max_file_bytes: number | null;
  drop_max_total_bytes: number | null;
  drop_max_files: number | null;
  upload_count: number;
  upload_bytes: number;
  created_by: string;
  created_by_name: string;
  created_at: number;
  revoked_at: number | null;
  /** Whether the link can be retrieved with `api.shareLink`. */
  link_available: boolean;
  /** Kinds of the deliveries switched on besides the web page. */
  deliveries: string[];
}

export interface ShareWithUrl {
  share: Share;
  url: string;
}

export interface NewShare {
  kind: ShareKind;
  mount: string;
  path: string;
  label?: string;
  password?: string | null;
  expires_at?: number | null;
  max_downloads?: number | null;
  drop_max_file_bytes?: number | null;
  drop_max_total_bytes?: number | null;
  drop_max_files?: number | null;
  /** Deliveries to switch on besides the web page. */
  deliveries?: string[];
}

/** Absent fields are kept; `null` clears a value. */
export type ShareUpdate = Partial<Omit<NewShare, "kind" | "mount" | "path">>;

export interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  action: string;
  share_id: string | null;
  ip: string;
  detail: string;
}

/** The ways to sign in that the server offers. */
export interface LoginMethods {
  oidc: boolean;
  password: boolean;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

/** Called when the server reports that the session is gone. */
let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") {
    // Required by the server's CSRF guard for every state-changing request.
    headers["X-Fileport-CSRF"] = "1";
    headers["Content-Type"] = "application/json";
  }
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
    });
  } catch {
    throw new ApiError(0, "network", "network error");
  }
  if (res.status === 204) return undefined as T;
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    if (res.status === 401) onUnauthorized();
    throw new ApiError(res.status, data?.error ?? "error", data?.message ?? res.statusText);
  }
  return data as T;
}

const enc = encodeURIComponent;

export const api = {
  me: () => request<Me>("GET", "/api/me"),
  loginMethods: () => request<LoginMethods>("GET", "/auth/methods"),
  login: (username: string, password: string) =>
    request<void>("POST", "/auth/password", { username, password }),
  logout: () => request<void>("POST", "/auth/logout"),
  mounts: () => request<Mount[]>("GET", "/api/mounts"),
  list: (mount: string, path: string) =>
    request<Listing>("GET", `/api/fs/${enc(mount)}?path=${enc(path)}`),
  shares: () => request<Share[]>("GET", "/api/shares"),
  createShare: (share: NewShare) => request<ShareWithUrl>("POST", "/api/shares", share),
  updateShare: (id: string, update: ShareUpdate) =>
    request<Share>("PATCH", `/api/shares/${enc(id)}`, update),
  shareLink: (id: string) => request<{ url: string }>("GET", `/api/shares/${enc(id)}/link`),
  revokeShare: (id: string) => request<Share>("POST", `/api/shares/${enc(id)}/revoke`),
  rotateShare: (id: string) => request<ShareWithUrl>("POST", `/api/shares/${enc(id)}/rotate`),
  deleteShare: (id: string) => request<void>("DELETE", `/api/shares/${enc(id)}`),
  audit: (params: { share_id?: string; before?: number; limit?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.share_id) q.set("share_id", params.share_id);
    if (params.before) q.set("before", String(params.before));
    if (params.limit) q.set("limit", String(params.limit));
    return request<AuditEntry[]>("GET", `/api/audit?${q}`);
  },
};
