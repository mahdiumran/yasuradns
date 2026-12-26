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

export interface ManagedUser extends User {
  disabled: boolean;
  sessions_count: number;
}

export interface LockoutRow {
  ip: string;
  failures: number;
  last_attempt: string;
  locked_until: string;
  remaining_seconds: number;
  locked: boolean;
}

export interface Fail2banStatus {
  available: boolean;
  reason?: string;
  active: boolean;
  banned: string[];
  bantime: number;
  findtime: number;
  maxretry: number;
}

export interface Fail2banWhitelistRow {
  id: number;
  cidr: string;
  note: string;
  created_at: string;
}

export interface PortsResponse {
  available: boolean;
  reason?: string;
  web: number;
  ssh: number;
  web_managed: boolean;
  ssh_managed: boolean;
  listeners: number[];
  confirm_phrase: string;
  warnings: { web: string[]; ssh: string[] };
}

export interface PortChangeResult {
  kind: "web" | "ssh";
  old_port: number;
  new_port: number;
  old_still_open: boolean;
  url?: string;
}

export interface Fail2banSettings {
  enabled: boolean;
  bantime: string;
  findtime: string;
  maxretry: number;
}

export interface Fail2banSettingsResponse {
  settings: Fail2banSettings;
  available: boolean;
  reason?: string;
  active: boolean;
  live: { bantime: number; findtime: number; maxretry: number };
}

export type ManagedUsersResponse = ManagedUser[];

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
  unbound: {
    status: "ok" | "degraded" | string;
    supervised: boolean;
    version?: string;
    uptime_s?: number;
    extended_ok?: boolean;
    degraded?: { reason: string; message: string };
  };
  stats_available?: boolean;
  qps: number;
  blocked_today: number;
  blocklist_count: number;
  draft_revision: number;
  applied_revision: number;
  pending: boolean;
  pending_count: number;
  resources: {
    available?: boolean;
    stale?: boolean;
    cpu_pct: number;
    rss: number;
    load1?: number;
    disk_used: number;
    disk_total: number;
    temp_c?: number | null;
  };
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
  actor?: string;
  ip: string;
  action: string;
  entity?: string;
  entity_id?: string;
  summary?: string;
  before_json?: string;
  after_json?: string;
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

export interface Client {
  cidr: string;
  family?: string;
  note?: string;
}

export interface ClientsResponse {
  clients: Client[];
  loopback: Client[];
  operator_ip: string;
  would_exclude: boolean;
  draft_revision: number;
}

export interface Forwarder {
  id: number;
  name: string;
  upstreams: string[];
  note?: string;
}

export interface ForwardersResponse {
  forwarders: Forwarder[];
  draft_revision: number;
}

export interface ForwarderTestResult {
  ok: boolean;
  latency_ms?: number;
  error?: string;
  rcode?: string;
  upstream: string;
}

export interface Resolver {
  id?: number;
  addr: string;
  sort?: number;
}

export interface ResolversResponse {
  resolvers: Resolver[];
  draft_revision: number;
}

export interface Host {
  id: number;
  ip: string;
  family?: string;
  names: string[];
  note?: string;
}

export interface HostsResponse {
  hosts: Host[];
  draft_revision: number;
}

export const INSPECTOR_TYPES = [
  "A",
  "AAAA",
  "MX",
  "TXT",
  "CNAME",
  "NS",
  "SOA",
  "SRV",
  "ANY",
] as const;

export type InspectorRecordType = (typeof INSPECTOR_TYPES)[number];

export type InspectorVerdictKey =
  | "resolved"
  | "blocked"
  | "whitelisted"
  | "noanswer"
  | "nxdomain"
  | "servfail";

export interface InspectorAnswer {
  name: string;
  type: string;
  ttl: string;
  value: string;
}

export interface InspectorQueryResult {
  domain: string;
  type: string;
  rcode: string;
  rcode_num: number;
  answers: InspectorAnswer[];
  elapsed_ms: number;
  verdict: InspectorVerdictKey | string;
  error?: string;
}

export interface InspectorContext {
  whitelist_matched: boolean;
  whitelist_entry?: string;
  blacklist_matched: boolean;
  blacklist_entry?: string;
  cdb_available: boolean;
  cdb_hit: boolean;
  cdb_match?: string;
  cdb_error?: string;
  local_data_matched: boolean;
  local_data_ip?: string;
  local_data_names: string[];
  forwarder_matched: boolean;
  forwarder_zone?: string;
  forwarder_upstreams: string[];
  sinkhole_ips: string[];
  recursion: string;
}

export interface InspectorInspection {
  domain: string;
  verdict: InspectorVerdictKey | string;
  results: InspectorQueryResult[];
  explanation: string[];
  context: InspectorContext;
}

export interface InspectorFavorite {
  id: number;
  domain: string;
  rrtype: string;
  sort: number;
}

export interface InspectorFavoritesResponse {
  favorites: InspectorFavorite[];
}

export interface InspectorFavoriteSaveResponse {
  favorites: InspectorFavorite[];
  favorite: InspectorFavorite;
}

export interface InspectorFavoriteDeleteResponse {
  favorites: InspectorFavorite[];
  deleted_id: number;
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

export interface ImportSummary {
  detected: boolean;
  files: { path: string; kind: string; status: string; count: number; message?: string; skipped?: { line: number; value?: string; reason: string }[] }[] | null;
  conflicts?: { kind: string; value: string; reason: string }[];
  counts: Record<string, number>;
  users?: { username: string; role: string; source: string }[];
  notes?: string[];
  warnings?: string[];
  unmodeled?: string[];
  stripped_modeled?: string[];
}

export interface ImportScan {
  summary: ImportSummary;
  custom_snippet: string;
}

export interface ImportResult {
  backup_path?: string;
  draft_revision?: number;
  applied?: boolean;
  warnings?: string[];
  rollback_hint?: string;
}
