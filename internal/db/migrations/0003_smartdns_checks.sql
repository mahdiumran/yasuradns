-- One row per SmartDNS upstream per minute; the panel keeps 24 hours.
CREATE TABLE smartdns_checks (
  ts INTEGER NOT NULL, -- unix seconds
  server TEXT NOT NULL,
  ok INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (server, ts)
) WITHOUT ROWID;
CREATE INDEX idx_smartdns_checks_ts ON smartdns_checks(ts);
