CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'superuser' CHECK(role IN ('superuser','noc','viewer')),
  pw_version INTEGER NOT NULL DEFAULT 1,
  disabled INTEGER NOT NULL DEFAULT 0,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
) STRICT;

CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL,
  ok INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX idx_login_attempts_ip_ts ON login_attempts(ip, ts);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor_id INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  entity TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  before_json TEXT NOT NULL DEFAULT '',
  after_json TEXT NOT NULL DEFAULT '',
  job_id TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
) STRICT;

CREATE TABLE config_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  actor_id INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','applied','superseded','rolled_back')),
  state_json TEXT NOT NULL,
  files_json TEXT NOT NULL DEFAULT '{}',
  sha256 TEXT NOT NULL DEFAULT '',
  applied_at TEXT
) STRICT;

CREATE TABLE drift_state (
  path TEXT PRIMARY KEY,
  on_disk_sha TEXT NOT NULL,
  expected_sha TEXT NOT NULL,
  detected_at TEXT NOT NULL
) STRICT;

CREATE TABLE whitelist_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE blacklist_local (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('domain','url')),
  value TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
) STRICT;

CREATE TABLE blocklist_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  url TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  sort INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT '',
  last_checked_at TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE blocklist_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running',
  source_count INTEGER NOT NULL DEFAULT 0,
  domain_count INTEGER NOT NULL DEFAULT 0,
  prev_count INTEGER NOT NULL DEFAULT 0,
  build_ms INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT '',
  job_id TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cidr TEXT NOT NULL UNIQUE,
  family TEXT NOT NULL CHECK(family IN ('v4','v6')),
  note TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE lamanlabuh_ips (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL UNIQUE,
  family TEXT NOT NULL CHECK(family IN ('v4','v6')),
  enabled INTEGER NOT NULL DEFAULT 1,
  sort INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE forwarder_zones (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  upstreams_json TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE parent_resolvers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  addr TEXT NOT NULL UNIQUE,
  sort INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE hosts_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  family TEXT NOT NULL CHECK(family IN ('v4','v6')),
  names_json TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE inspector_favorites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  rrtype TEXT NOT NULL DEFAULT 'A',
  sort INTEGER NOT NULL DEFAULT 0,
  UNIQUE(domain, rrtype)
) STRICT;

CREATE TABLE bloomfilter_zones (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  zone TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
) STRICT;

CREATE TABLE fail2ban_whitelist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cidr TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
) STRICT;

CREATE TABLE metrics_samples (
  ts TEXT PRIMARY KEY,
  queries INTEGER NOT NULL DEFAULT 0,
  allowed INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  cache_hits INTEGER NOT NULL DEFAULT 0,
  cache_miss INTEGER NOT NULL DEFAULT 0,
  recursion INTEGER NOT NULL DEFAULT 0,
  dnssec INTEGER NOT NULL DEFAULT 0,
  tcp_queries INTEGER NOT NULL DEFAULT 0,
  udp_queries INTEGER NOT NULL DEFAULT 0,
  resp_ms_p50 REAL NOT NULL DEFAULT 0,
  resp_ms_p95 REAL NOT NULL DEFAULT 0,
  resp_ms_p99 REAL NOT NULL DEFAULT 0,
  live_clients INTEGER NOT NULL DEFAULT 0,
  rss INTEGER NOT NULL DEFAULT 0,
  cpu_pct REAL NOT NULL DEFAULT 0,
  load1 REAL NOT NULL DEFAULT 0,
  disk_used INTEGER NOT NULL DEFAULT 0,
  disk_total INTEGER NOT NULL DEFAULT 0,
  temp_c REAL,
  blocklist_hits INTEGER NOT NULL DEFAULT 0,
  unbound_ok INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE metrics_rollup (
  ts TEXT NOT NULL,
  interval_s INTEGER NOT NULL,
  queries INTEGER NOT NULL DEFAULT 0,
  allowed INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  cache_hits INTEGER NOT NULL DEFAULT 0,
  cache_miss INTEGER NOT NULL DEFAULT 0,
  resp_ms_p50 REAL NOT NULL DEFAULT 0,
  resp_ms_p95 REAL NOT NULL DEFAULT 0,
  resp_ms_p99 REAL NOT NULL DEFAULT 0,
  live_clients INTEGER NOT NULL DEFAULT 0,
  rss_avg REAL NOT NULL DEFAULT 0,
  cpu_avg REAL NOT NULL DEFAULT 0,
  disk_used REAL NOT NULL DEFAULT 0,
  disk_total REAL NOT NULL DEFAULT 0,
  temp_avg REAL,
  PRIMARY KEY(ts, interval_s)
) STRICT;

CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  actor_id INTEGER NOT NULL DEFAULT 0,
  params_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE job_logs (
  job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  ts TEXT NOT NULL,
  stream TEXT NOT NULL DEFAULT 'stdout',
  line TEXT NOT NULL,
  PRIMARY KEY(job_id, seq)
) STRICT;

CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE import_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'scanned',
  summary_json TEXT NOT NULL DEFAULT '{}',
  log_job_id TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE mfa_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL
) STRICT;

INSERT INTO settings(k, v) VALUES
  ('draft_revision','0'),
  ('applied_revision','0'),
  ('dnssec','yes'),
  ('safesearch','no'),
  ('do_ip6','yes'),
  ('refuse_any','no'),
  ('web_port','40443'),
  ('ssh_port','22'),
  ('tproxy_enabled','no'),
  ('extended_statistics','yes'),
  ('query_streaming_enabled','no'),
  ('bloomfilter_size','256m'),
  ('bloomfilter_interval','86400'),
  ('bloomfilter_threshold','200'),
  ('bloomfilter_ratelimit','1000'),
  ('fail2ban_ssh_enabled','no'),
  ('fail2ban_ssh_bantime','1h'),
  ('fail2ban_ssh_findtime','10m'),
  ('fail2ban_ssh_maxretry','5'),
  ('snmp_community',''),
  ('cache_msg','256m'),
  ('cache_rrset','640m'),
  ('cache_key','256m'),
  ('cache_neg','120m'),
  ('cache_infra','400000');
