export interface User {
  id: number;
  username: string;
  role: "superuser" | "noc" | "viewer";
  totp_enabled: boolean;
}

export interface SessionResponse {
  user: User;
  csrf_token: string;
}

export interface SessionRow {
  id: number;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip: string;
  user_agent: string;
  current: boolean;
}

export interface Activation {
  kind: "none" | "reload" | "restart";
  reasons?: string[];
}

export interface FileDiff {
  path: string;
  status: "added" | "removed" | "changed" | "unchanged";
  patch?: string;
  added: number;
  removed: number;
}

export interface ConfigStatus {
  draft_revision: number;
  applied_revision: number;
  has_applied: boolean;
  pending: boolean;
  pending_count: number;
  changed_files: number;
  activation: Activation;
  files: FileDiff[];
}

export interface ConfigDiff {
  files: FileDiff[];
  activation: Activation;
}

export interface LamanlabuhIP {
  id?: number;
  ip: string;
  family?: string;
  enabled: boolean;
  sort?: number;
}

export interface LamanlabuhResponse {
  ips: LamanlabuhIP[];
  draft_revision: number;
}

export interface Overview {
  version: string;
  unbound: { status: string; supervised: boolean; version?: string };
  qps: number;
  blocked_today: number;
  blocklist_count: number;
  draft_revision: number;
  applied_revision: number;
  pending: boolean;
  pending_count: number;
  resources: { cpu_pct: number; rss: number; disk_used: number; disk_total: number };
}

export interface Job {
  id: string;
  type: string;
  status: string;
  actor_id: number;
  params?: unknown;
  result?: unknown;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface VersionRow {
  id: number;
  revision: number;
  actor_id: number;
  note: string;
  status: string;
  sha256: string;
  created_at: string;
  applied_at?: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor_id: number;
  ip: string;
  action: string;
  entity?: string;
  entity_id?: string;
  summary?: string;
  job_id?: string;
  result?: string;
}

export function isIPAddress(value: string): 0 | 4 | 6 {
  const v = value.trim();
  if (!v) return 0;
  if (/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(v)) {
    const parts = v.split(".").map(Number);
    return parts.every((p) => p >= 0 && p <= 255) ? 4 : 0;
  }
  if (!v.includes(":")) return 0;
  if (v.includes("%")) return 0;
  const halves = v.split("::");
  if (halves.length > 2) return 0;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const all = [...left, ...right];
  if (halves.length === 1 && all.length !== 8) return 0;
  if (halves.length === 2 && all.length > 7) return 0;
  let v4Seen = false;
  for (let i = 0; i < all.length; i++) {
    const p = all[i];
    if (p.includes(".")) {
      if (i !== all.length - 1) return 0;
      if (isIPAddress(p) !== 4) return 0;
      v4Seen = true;
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return 0;
  }
  if (v4Seen && halves.length === 2 && all.length > 6) return 0;
  if (v4Seen && halves.length === 1) return 0;
  return 6;
}

export function formatDateTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat("id-ID", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "UTC",
  }).format(d) + " UTC";
}
