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

export interface WhitelistEntry {
  id: number;
  domain: string;
  note?: string;
  created_at?: string;
  updated_at?: string;
  conflict?: boolean;
  conflicts?: string[];
}

export interface BlacklistEntry {
  id: number;
  kind: string;
  value: string;
  note?: string;
  created_at?: string;
  conflict?: boolean;
  conflicts?: string[];
  /** Optional metadata if the API provides it; local entries default to manual. */
  source?: string;
  present_in_komdigi?: boolean;
}

export interface WhitelistResponse {
  entries: WhitelistEntry[];
  draft_revision: number;
}

export interface BlacklistResponse {
  entries: BlacklistEntry[];
  draft_revision: number;
}

export interface BulkDuplicate {
  line: number;
  value: string;
}

export interface BulkInvalidLine {
  line: number;
  value: string;
  error: string;
}

export interface BulkResponse<T = unknown> {
  added: T[];
  duplicates: BulkDuplicate[];
  invalid: BulkInvalidLine[];
  draft_revision: number;
}

export interface BlocklistSource {
  id: number;
  url: string;
  enabled: boolean;
  sort: number;
  last_status?: string;
  last_checked_at?: string;
  last_latency_ms?: number;
  last_bytes?: number;
}

export interface BlocklistSourcesResponse {
  sources: BlocklistSource[];
  draft_revision: number;
}

export interface SourceTestRejected {
  line: number;
  value: string;
  reason: string;
}

export interface SourceTestResult {
  source_id: number;
  ok: boolean;
  error?: string;
  http_status?: number;
  final_url?: string;
  bytes?: number;
  latency_ms?: number;
  domains?: number;
  rejected_total?: number;
  rejected?: SourceTestRejected[];
  last_status?: string;
  checked_at?: string;
}

export interface BlocklistRun {
  id: number;
  started_at: string;
  finished_at?: string;
  status: string;
  source_count: number;
  domain_count: number;
  prev_count: number;
  build_ms: number;
  health: string;
  job_id: string;
}

export interface BlocklistRunsResponse {
  runs: BlocklistRun[];
}

export interface BlocklistRunSummary {
  source_count?: number;
  domain_count?: number;
  prev_count?: number;
  rejected?: string[];
  health?: string;
  build_ms?: number;
  rolled_back?: boolean;
  evidence?: string;
  error?: string;
  code?: string;
  run_id?: number;
}

export interface TrustLookupResult {
  domain: string;
  verdict: string;
  chain: string[];
  match?: string;
  cdb_hit?: string;
  whitelisted: boolean;
  blacklisted_local: boolean;
  blacklisted_cdb: boolean;
  whitelist: { matched: boolean; entry?: string };
  local: { matched: boolean; entry?: string; value?: string };
  cdb: { available: boolean; hit: boolean; match?: string; error?: string };
}

export interface TrustSearchResult {
  query: string;
  limit: number;
  timeout_ms: number;
  returned: number;
  matches: number;
  truncated: boolean;
  timed_out: boolean;
  scanned: number;
  elapsed_ms: number;
  results: string[];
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
