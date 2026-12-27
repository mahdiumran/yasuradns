# YasuraDNS v2 M6 — Monitoring, Statistics & Activity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax (`- [ ]`). Every task ends with passing tests and one commit.

**Goal:** Deliver the reorganized monitoring surface: a 60 s metrics sampler with rollups, statistics APIs and SSE, live clients, live request view with explicit opt-in streaming, snapshot-backed Permintaan, unified Aktivitas timeline, dashboard charts, and all charts rendered with bundled assets (no CDN).

**Architecture:** `yasuradns sampler` (cron via `yasuradns-metrics.timer`) calls the helper's typed `stats.dump`/`stats.clients` ops and stores 60 s rows in `metrics_samples`; rollups aggregate into `metrics_rollup` (1 m and 1 h). The web process serves read-only stats APIs and an SSE stream (`stats_noreset` deltas). `extended-statistics` (enabled by M4) supplies response-time percentiles; older/unsupported builds degrade gracefully with an explicit "tidak tersedia" state. Permintaan uses `dump_requestlist` snapshots and optional opt-in query-log tailing with a bounded ring buffer. Aktivitas is derived from `events` plus audit/job records.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§8.5, §9 metrics tables, §10, §11 Statistik/Permintaan/Aktivitas/Dashboard, §15)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1 (API/SSE/jobs/events/helper), M2 (patched engine/status), M4 (options: `extended-statistics`, query streaming setting).

## Scope

M6 owns sampler + timers + retention, metrics/statistics APIs + SSE + export, Dashboard charts, Statistik screen redesign, live clients, Permintaan snapshot + optional streaming, Aktivitas timeline, and resource cards. It does **not** implement maintenance/security actions (M5 owns those) or importer/migration (M7); it consumes their events.

## Review Focus

1. Unbound unavailable or `stats` timeout must produce an explicit error/degraded state, not zeros that look healthy.
2. Counter wrap/reset must not produce large negative deltas; reset clears counters correctly.
3. Rollup aggregation must be exact and bounded; retention must cap disk growth.
4. Empty/sparse ranges render an honest empty state, not a broken chart.
5. Query streaming is opt-in, explains I/O cost, caps memory/disk, and degrades gracefully.
6. SSE has heartbeat, cleans up on disconnect, and works through nginx with buffering disabled.
7. All charts and fonts are bundled locally (no CDN).

---

## File Structure

```
cmd/yasuradns/sampler.go                   # `yasuradns sampler` subcommand entrypoint
internal/metrics/types.go              # Sample, Rollup, Delta, Snapshot types
internal/metrics/sampler.go            # read helper stats, compute deltas, insert
internal/metrics/sampler_test.go
internal/metrics/rollup.go             # raw→1m→1h aggregation + retention
internal/metrics/rollup_test.go
internal/metrics/store.go              # queries for ranges, latest, totals
internal/metrics/store_test.go
internal/metrics/parse.go              # parse unbound-control stats / extended output
internal/metrics/parse_test.go
internal/helper/ops_stats.go           # stats.dump / stats.clients / stats.reset (typed exec)
internal/helper/ops_stats_test.go
internal/api/stats_handlers.go         # /api/stats, /stream, /clients, reset, export
internal/api/stats_handlers_test.go
internal/api/requests_handlers.go      # /api/requests snapshot + optional streaming ring
internal/api/requests_handlers_test.go
internal/api/activity_handlers.go      # /api/activity unified timeline
internal/api/activity_handlers_test.go
internal/activity/activity.go          # event aggregation/query
internal/requests/ring.go              # bounded ring buffer + log tailer (opt-in)
internal/requests/ring_test.go
systemd/yasuradns-metrics.timer
web/src/routes/dashboard.tsx           # upgrade with charts/cards
web/src/routes/statistics.tsx
web/src/routes/requests.tsx
web/src/routes/activity.tsx
web/src/components/charts/{AreaChart,DonutChart,Sparkline,ResponseTimeChart}.tsx
web/src/components/stats/{TotalQueriesBox,CachePerfChart,LiveClients}.tsx
```

---

### Task 1: Metrics schema check, types and retention contract

**Files:**
- Create: `internal/metrics/types.go`, tests
- Create: `internal/metrics/migrate_test.go` (verify M1 schema has all columns; add a forward `0002_metrics.sql` only if needed)

**Interfaces:**
- Consumes: M1 `0001_init.sql` metrics tables.
- Produces:
  ```go
  type Sample struct {
      At time.Time
      TotalQueries, Allowed, Blocked int64
      CacheHits, CacheMisses int64
      RecursionCount, DNSSECValidations int64
      TCPQueries, UDPQueries int64
      P50Ms, P95Ms, P99Ms float64
      LiveClients int64
      RSSBytes, CPUPct, Load1 float64
      DiskUsedPct, TempC float64
      BlocklistHits int64
  }
  type Rollup struct { Bucket time.Time; Sample; BucketSeconds int }
  type StatsPayload struct { TotalQueries int64; ... } // API view
  ```

- [ ] **Step 1: Write failing tests** asserting the M1 schema already has `metrics_samples`/`metrics_rollup` columns needed (allowed, blocked, cache, recursion, dnssec, tcp/udp, p50/p95/p99, live_clients, resources, blocklist_hits) and that a forward migration exists if any column is missing. Assert `Sample` JSON tags are stable/camelCase documented.
- [ ] **Step 2: Run to fail** — `go test ./internal/metrics` → FAIL if columns/types absent.
- [ ] **Step 3: Implement** types and (if necessary) `internal/store/migrations/0002_metrics.sql` adding missing columns/indexes. Record retention policy constants: raw 7 d, 1 m 30 d, 1 h 1 y.
- [ ] **Step 4: Verify** — `go test ./internal/metrics ./internal/store` → PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/metrics internal/store && git commit -m "feat: metrics types, schema check and retention contract"
```

---

### Task 2: Parse Unbound stats and extended statistics

**Files:**
- Create: `internal/metrics/parse.go`, `internal/metrics/parse_test.go`
- Fixtures: `internal/metrics/testdata/stats.txt`, `stats_extended.txt`, `stats_legacy.txt`

**Interfaces:**
- Consumes: `unbound-control stats_noreset` and `stats` (or `dump_cache`/extended output) text; extended-statistics response-time histogram format.
- Produces:
  ```go
  func ParseStats(text string) (RawStats, error)
  func PercentilesFromHistogram(text string) (p50, p95, p99 float64, ok bool)
  ```
  `RawStats` includes `total.num.queries`, `total.num.cachehits`, `total.num.cachemiss`, `num.queries`, `num.recursivereplies`, `num.dnssec.*`, `num.query.tcp`, `num.query.udp`, `num.query.type.*`, `total.recursion.time.avg`, `time.up`, `time.elapsed`, `total.num.queries_ip_ratelimited`, blacklist counter, and extended response-time histogram buckets when present.

- [ ] **Step 1: Write failing tests** — parse production-like fixture field by field; missing extended keys → `ok=false` without error; histogram percentile math against a known fixture (interpolation documented); malformed/garbage lines ignored safely but empty input returns error; blacklist hit counter parsed when supported and zero/flag when not.
- [ ] **Step 2: Run to fail** — `go test ./internal/metrics` → FAIL.
- [ ] **Step 3: Implement** robust line parser (key=value), histogram percentile calculator, support/version flags. No shell parsing of untrusted commands.
- [ ] **Step 4: Verify** — `go test ./internal/metrics -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/metrics && git commit -m "feat: parse Unbound stats and extended response-time percentiles"
```

---

### Task 3: Typed helper stats operations

**Files:**
- Create: `internal/helper/ops_stats.go`, `internal/helper/ops_stats_test.go`
- Modify: `internal/helper/protocol.go`, `internal/helper/server.go`

**Interfaces:**
- Consumes: M1 helper server, M2 binary paths.
- Produces helper ops:
  - `stats.dump` → runs bounded-timeout typed `unbound-control -c <conf> stats_noreset`, returns raw output + parsed `RawStats` + extended availability.
  - `stats.clients` → typed `unbound-control list_clients` + `dump_requestlist` (bounded), returns live client snapshot.
  - `stats.reset` → typed `unbound-control stats` reset semantics only after explicit confirmation (audit).
  `Result` structs: `StatsDump{Text, Parsed, ExtendedOK, UnboundOK}`, `ClientsSnapshot{Clients []ClientUse, Requests []RequestRow}`.

- [ ] **Step 1: Write failing tests** — helper rejects unknown op; command timeout → structured error with `degraded`; `unbound-control` exit failure → error not zeroes; fake control outputs parse correctly; `stats.reset` requires explicit confirm field; audit recorded; peer/token checks unchanged.
- [ ] **Step 2: Run to fail** — `go test ./internal/helper` → FAIL.
- [ ] **Step 3: Implement** typed exec with context timeouts (e.g. 5 s), capture bounded stdout/stderr, return structured errors, wire into server switch and `Deps`. Never use shell.
- [ ] **Step 4: Verify** — `go test ./internal/helper -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/helper && git commit -m "feat: typed helper stats dump, clients and reset ops"
```

---

### Task 4: Sampler core with delta/wrap handling

**Files:**
- Create: `internal/metrics/sampler.go`, `internal/metrics/sampler_test.go`

**Interfaces:**
- Consumes: Task 2 parser, Task 3 helper client (interface injected for tests).
- Produces:
  ```go
  type StatsSource interface { Dump(ctx context.Context) (StatsDump, error) }
  type ResourceSource interface { Resources(ctx context.Context) (Resources, error) }
  type Sampler struct { DB *sql.DB; Stats StatsSource; Res Resources; Now func() time.Time }
  func (s *Sampler) Once(ctx context.Context) (Sample, error)
  func Delta(prev, cur int64) (int64, bool) // false on counter reset/wrap
  ```
  Uses `stats_noreset` so counters are cumulative; computes per-interval deltas; skips negative deltas with flag; stores row even if only some metrics available; records `sampler_error` event on unavailable Unbound (throttled, not every minute spamming).

- [ ] **Step 1: Write failing tests** — complete happy path inserts one row; counter wrap (cur < prev) → delta skipped, not negative; first ever sample stores baseline with zero deltas; `Dump` error returns error + throttled event and no fake zero row that looks healthy (or a row marked `unbound_ok=0` if schema supports); elapsed-reset detected; `Once` is idempotent for same `Now` bucket (primary key).
- [ ] **Step 2: Run to fail** — `go test ./internal/metrics` → FAIL.
- [ ] **Step 3: Implement** sampler with injectable clock/sources, delta computation, persistence, throttle for error events. Collect local resources (`/proc`, `syscall.Statfs`, loadavg, optional temp sensor read; absent sensor → null/omitted).
- [ ] **Step 4: Verify** — `go test ./internal/metrics -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/metrics && git commit -m "feat: metrics sampler with delta wrap safety and resource capture"
```

---

### Task 5: `yasuradns sampler` subcommand and timer

**Files:**
- Create: `cmd/yasuradns/sampler.go`, `systemd/yasuradns-metrics.timer`, `systemd/yasuradns-metrics.service` (oneshot)
- Modify: `internal/deploy/templates_test.go`, `install.sh`

**Interfaces:**
- Consumes: Task 4, helper socket.
- Produces: `yasuradns sampler` connects to helper (service user/member of `unbound`/helper group per M1), runs `Once` with timeout, exits non-zero on failure without partial writes. systemd timer: `OnCalendar=*:0/1`, `Persistent=true`, service `Type=oneshot`.

- [ ] **Step 1: Write failing tests** — template test asserts timer 60 s cadence, persistent, runs as `yasuradns` user, ExecStart `yasuradns sampler`; CLI test with fake helper socket / `--once --dry-run`; exit code on unavailable Unbound is non-zero but throttled event logged.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** subcommand using existing config/env paths, systemd unit templates, install.sh install+enable timer only when `yasuradns-helper` active. Document sampled-at alignment.
- [ ] **Step 4: Verify** — `go test ./cmd/yasuradns ./internal/deploy -race`, `bash -n install.sh`.
- [ ] **Step 5: Commit**

```bash
git add cmd systemd install.sh internal/deploy && git commit -m "feat: sampler subcommand and per-minute metrics timer"
```

---

### Task 6: Rollups and retention

**Files:**
- Create: `internal/metrics/rollup.go`, `internal/metrics/rollup_test.go`

**Interfaces:**
- Consumes: `metrics_samples`, `metrics_rollup`.
- Produces:
  ```go
  func Rollup(ctx context.Context, db *sql.DB, from, to time.Time) error
  func Prune(ctx context.Context, db *sql.DB, now time.Time, policy RetentionPolicy) error
  ```
  Raw → 1 m rows (avg/sum as appropriate: counts summed per minute, gauges averaged, percentiles aggregated via max/weighted documented rule), 1 m → 1 h. Retention: raw 7 d, 1 m 30 d, 1 h 1 y. Idempotent upserts.

- [ ] **Step 1: Write failing tests** — exact sums/averages on fixture samples for 1 m and 1 h buckets; partial/minutes missing handled (bucket with fewer samples still accurate, no divide-by-zero); idempotent re-run does not double; prune deletes only older than policy and leaves boundaries intact; large range performance bounded (index use).
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** SQL aggregation where practical, Go for percentile rules; run rollup + prune from sampler after insert (or scheduled daily); transaction-safe.
- [ ] **Step 4: Verify** — `go test ./internal/metrics -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/metrics && git commit -m "feat: metrics rollups and bounded retention"
```

---

### Task 7: Statistics API, SSE and CSV export

**Files:**
- Create: `internal/api/stats_handlers.go`, `internal/api/stats_handlers_test.go`
- Modify: `internal/api/server.go`, M1 SSE helper if shared

**Interfaces:**
- Consumes: Task 6 store queries, Task 3 helper ops.
- Produces endpoints:
  - `GET /api/stats` → summary + latest sample + grouped counters with availability flags.
  - `GET /api/stats/stream` (SSE) → `stats_noreset` live deltas + `total-queries box` data (queries/s, blocked/s, cache hit ratio, p50/p95/p99, live clients), heartbeat every 15 s, closes on client disconnect.
  - `GET /api/stats/clients` → live clients snapshot from helper (typed `stats.clients`), explicit unavailable state.
  - `GET /api/metrics?range=1h|24h|7d|30d|1y&step=` → downsampled series for charts (total queries, allowed/blocked, cache performance, response times, clients, resources).
  - `POST /api/stats/reset` → superuser? (document: role NOC/superuser per authz; typed confirm), calls helper `stats.reset`, audited, event.
  - `GET /api/stats/export?range=` → CSV.
  - `GET /api/resources` → latest resource gauges.
  - `GET /api/overview` → status hero aggregate with explicit unavailable fields.

- [ ] **Step 1: Write failing tests** — SSE emits initial event, deltas computed correctly across consecutive snapshots, heartbeat (fake ticker) emits ping, stream ends context cancellation; Unbound unavailable → SSE event `degraded` not silent zeros; stale/counter-reset snapshot handled; range downsampling picks correct rollup table; CSV headers/escaping; reset requires confirmation + audit; viewer allowed read, NOC/superuser per matrix; 409/stale not relevant.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** handlers, range/step validation, SSE hub, CSV writer. Ensure nginx config (M1/M7) has `proxy_buffering off` for `/api/stats/stream` (add note/verify in M7 too).
- [ ] **Step 4: Verify** — `go test ./internal/api -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/api && git commit -m "feat: statistics APIs, SSE deltas, live clients and CSV export"
```

---

### Task 8: Permintaan snapshot and optional opt-in query streaming

**Files:**
- Create: `internal/api/requests_handlers.go`, `internal/api/requests_handlers_test.go`
- Create: `internal/requests/ring.go`, `internal/requests/ring_test.go`
- Modify: setting `query_streaming_enabled` handling (already stored by M4)

**Interfaces:**
- Consumes: helper `stats.clients`/`stats.dump` request list; query log tail source.
- Produces:
  - `GET /api/requests?since=` → snapshot rows client/domain/type/elapsed from `dump_requestlist`, with `streaming_enabled` and availability flags.
  - `POST /api/requests/stream`? (SSE endpoint or `GET /api/requests/stream`) when `query_streaming_enabled=yes`: tails Unbound log for query lines into a bounded ring buffer (e.g. last 500 rows, max bytes), pushes new rows; when disabled, returns 409/`streaming_disabled` with explanation. Helper op or tailer under service account; no shell.
  - Ring: `type Ring struct { cap int; ... } Push(row) []row O(1)`, drop-oldest.

- [ ] **Step 1: Write failing tests** — parse `dump_requestlist` fixture (various formats, empty, header, errors); streaming disabled returns explicit state, never fake rows; ring bounded capacity and drop-oldest order; tailer handles rotation/truncation, backpressure, stops on context cancel; filters query (type/domain/client) applied server-side; no full-file load; explicit I/O warning text stored in setting/API.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** snapshot API, bounded ring/tailer (open file with typed path from config, seek to end, line scanner with max line length), SSE stream, graceful degradation when `query-streaming` not supported/enabled. Log path from Unbound config (read-only).
- [ ] **Step 4: Verify** — `go test ./internal/requests ./internal/api -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/requests internal/api && git commit -m "feat: requests snapshot and opt-in bounded query streaming"
```

---

### Task 9: Unified Activity timeline API

**Files:**
- Create: `internal/activity/activity.go`, `internal/activity/activity_test.go`
- Create: `internal/api/activity_handlers.go`, `internal/api/activity_handlers_test.go`
- Create: `internal/events` query helpers if missing

**Interfaces:**
- Consumes: `events`, `audit`, `jobs`, `blocklist_runs`, `config_revisions`; M1/M2/M3/M5 emit records.
- Produces `GET /api/activity?type=&from=&to=&cursor=&limit=` returning unified items `{id, kind, severity, title, at, actor, links{diff,job,audit}, detail}` with kinds `apply|blocklist_run|login|config_change|crash_restart|maintenance|security|job_failure`. Cursor pagination, stable ordering.

- [ ] **Step 1: Write failing tests** — seed mixed events/audit/jobs → unified sorted timeline; type filters; time range; cursor pagination no duplicates across pages; links resolved to existing ids; empty DB returns empty list not error; viewer read allowed.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** SQL union/normalizer with indexes, API handler; ensure emitters from prior milestones populate enough fields (document required fields and add adapters for existing rows).
- [ ] **Step 4: Verify** — `go test ./internal/activity ./internal/api -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/activity internal/api && git commit -m "feat: unified activity timeline API"
```

---

### Task 10: Frontend charts and Dashboard/Statistik redesign

**Files:**
- Create: `web/src/components/charts/{AreaChart,DonutChart,Sparkline,ResponseTimeChart}.tsx` (bundled SVG or bundled chart lib; no CDN)
- Create: `web/src/components/stats/{TotalQueriesBox,CachePerfChart,LiveClients}.tsx`
- Modify: `web/src/routes/dashboard.tsx`, create `web/src/routes/statistics.tsx`
- Modify: router/nav (`Statistik` entry)
- Tests: Vitest component tests + Playwright `web/e2e/stats.spec.ts`

**Interfaces:**
- Consumes: Task 7/8 APIs and M1 SSE helper.
- Produces Dashboard: status hero (Unbound supervised state/uptime, QPS, blocked/s, allowed/s, cache hit ratio, p50), 24 h queries-vs-blocked chart, blocklist freshness card, resource cards (CPU/RAM/disk/load/temp), service health (nftables/TProxy/fail2ban/ports), pending changes card, recent events. Statistik: total-queries box, cache-performance chart, allowed-vs-blocked pie/donut, response-time graph (p50/p95/p99), live clients count/table, grouped Unbound counters with deltas/sparklines, blacklist hits, reset with confirmation, CSV export, range selector.

- [ ] **Step 1: Write failing component tests** — empty range renders explicit "tidak ada data" state; unavailable metric shows badge not 0; donut has accessible legend/values; response-time chart axes/units; SSE reconnect behavior; reset confirm dialog; component uses no external URL in rendered HTML (grep test for `http://`/`https://` asset refs).
- [ ] **Step 2: Run to fail** — `cd web && npm test`.
- [ ] **Step 3: Implement** bundled SVG charts (preferred for small surface) or bundled lib, theme-aware tokens, reduced-motion respected, SSE with fallback polling on error, Indonesian copy consistent. Update Dashboard and Statistik screens.
- [ ] **Step 4: Verify** — `cd web && npm test && npm run build`.
- [ ] **Step 5: Commit**

```bash
git add web && git commit -m "feat: dashboard and reorganized statistics screens with bundled charts"
```

---

### Task 11: Permintaan and Aktivitas frontend

**Files:**
- Create: `web/src/routes/requests.tsx`, `web/src/routes/activity.tsx`
- Create: `web/src/components/requests/RequestTable.tsx`, `web/src/components/activity/Timeline.tsx`
- Tests: Vitest + `web/e2e/activity-requests.spec.ts`

**Interfaces:**
- Consumes: Tasks 8/9 APIs, SSE streaming endpoint.
- Produces Permintaan: refreshable snapshot table (client, domain, type, elapsed) with filters/export; live clients view; optional streaming toggle respecting query-streaming setting with explicit I/O warning and disabled state (no fake live rows). Aktivitas: timeline with kind filters, links to diff/job/audit, pagination "Muat lebih banyak", empty state.

- [ ] **Step 1: Write failing component tests** — streaming disabled shows explanation + link to Opsi; snapshot refresh updates rows; filters client-side/server-side; timeline kind badges and links render; pagination loads next page without duplicates.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** UI screens, routes, nav entries, test IDs.
- [ ] **Step 4: Verify** — `cd web && npm test && npm run build`.
- [ ] **Step 5: Commit**

```bash
git add web && git commit -m "feat: requests and activity screens"
```

---

### Task 12: E2E, docs, final verification

**Files:**
- Create: `web/e2e/stats.spec.ts` (if not already in Task 10), extend `web/e2e/activity-requests.spec.ts`
- Modify: `docs/runbook.md`, `README.md`

- [ ] **Step 1: Write E2E** — dashboard loads live stats; Statistik range switch, total queries box, cache chart, donut, response-time graph, reset confirmation (simulated env), CSV download; live clients shows rows/unavailable state; Permintaan snapshot + streaming disabled explanation; Aktivitas timeline filter/links; empty/sparse data state.
- [ ] **Step 2: Run to fail** (`cd web && npm run e2e` against dev harness), add fixtures/test IDs/states, then pass.
- [ ] **Step 3: Document** sampler/timer operations, retention policy, SSE/nginx buffering requirement, query streaming opt-in/I/O, how to verify metrics on box, degraded semantics when Unbound/extended stats unavailable.
- [ ] **Step 4: Verify**

```bash
go build ./... && go vet ./... && go test ./...
cd web && npm test && npm run build && npm run e2e
bash -n install.sh
```

- [ ] **Step 5: Commit**

```bash
git add web docs README.md && git commit -m "test: monitoring e2e and metrics runbook"
```

---

## Self-Review

- **Spec coverage:** §8.5 sampler/rollups/SSE/charts/live clients/response percentiles/query streaming opt-in; §9 metrics schema; §10 `/api/stats*`, `/api/metrics`, `/api/requests`, `/api/activity`, `/api/resources`, `/api/overview`; §11 Dashboard/Statistik/Permintaan/Aktivitas; §15 monitoring tests; §12 no CDN; §8.4 blocklist hit counter.
- **Failure modes covered:** Unbound unavailable, stats timeout, counter wrap/reset, rollup correctness, retention/disk bounds, sparse/empty charts, query streaming opt-in/I/O/cap, SSE heartbeat/disconnect, no CDN.
- **Consumes but does not implement:** M2 engine check, M4 `extended-statistics`/query streaming option, M5 events/security, M7 cutover nginx SSE settings (verified there).

**Definition of done:** sampler + timer + rollups/retention running and tested; stats/SSE/clients/reset/export APIs work with explicit degraded states; Dashboard/Statistik/Permintaan/Aktivitas screens live with bundled charts; query streaming honors opt-in; full suite and e2e pass.
