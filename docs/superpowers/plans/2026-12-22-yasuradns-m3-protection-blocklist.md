# YasuraDNS v2 M3 — Protection & Blocklist Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Check off tasks as you go; each task ends with passing tests and one commit.

**Goal:** Ship CRUD/validation/apply flows for whitelist, manual blacklist, blocklist sources, the Go CDB builder with validate-before-swap and `.prev` fallback, and Trust DB+ lookup/search screens.

**Architecture:** Protection state lives in SQLite and renders `whitelist.conf`, local blacklist merge, and the CDB. The helper performs typed, ordered CDB operations: build staging → validate → snapshot active to `blacklist.db.prev` → atomic swap → post-swap probe → restore `.prev` + evidence on failure. All operations stream job logs over SSE and record audit/events.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§8.2–§8.5, §9, §10, §11, §15)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1 (pipeline/API/jobs), M2 (patched engine/checkconf support).

## Scope

M3 owns whitelist, manual blacklist, sources, CDB build/validate/swap/fallback, blocklist update job, Trust DB+ lookup and keyword search. It does **not** implement TProxy/bloomfilter/options (M4), security/users/maintenance (M5), metrics (M6), or migration (M7), though it seeds importer-ready types.

## Review Focus

1. A bad fetch/build/validation must never replace the active CDB.
2. Swap is ordered: validate staging → snapshot `.prev` → swap → post-swap probe; probe failure restores `.prev` byte-for-byte and records evidence.
3. Whitelist precedence wins over CDB and local blacklist; conflicts are visible.
4. URL entries reduce to host for CDB but remain URLs in the list view.
5. Keyword search is capped/timeout-bounded and never uses `shell_exec`.

---

## File Structure

```
internal/cdb/cdb.go                 # Go cdb_make writer + lookup reader
internal/cdb/cdb_test.go
internal/protection/state.go        # State types/load/restore/validation
internal/protection/render.go       # whitelist.conf, blacklist source snapshot
internal/blocklist/fetch.go         # HTTPS allowlist fetch, size/timeout caps
internal/blocklist/normalize.go     # domain/URL normalization + dedupe
internal/blocklist/validate.go      # min domains/bytes, HTML detection, anti-shrink
internal/blocklist/pipeline.go      # orchestrator job
internal/blocklist/swap.go          # validate-before-swap + .prev fallback
internal/helper/ops_blocklist.go
internal/api/protection_handlers.go
internal/api/blocklist_handlers.go
internal/api/trust_handlers.go
web/src/routes/{whitelist,blacklist,blocklist-sources,trust}.tsx
```

---

### Task 1: Go CDB writer and reader

**Files:**
- Create: `internal/cdb/cdb.go`, `internal/cdb/cdb_test.go`

**Interfaces:**
- Consumes: none.
- Produces:
  ```go
  type Writer struct{ ... }
  func NewWriter(w io.Writer) *Writer
  func (w *Writer) Add(key, value []byte) error
  func (w *Writer) Close() error
  type Reader struct{ ... }
  func Open(path string) (*Reader, error)
  func (r *Reader) Get(key []byte) ([]byte, bool, error)
  func (r *Reader) Close() error
  ```

- [ ] **Step 1: Write failing tests** — round-trip keys/values including empty value, ordering/dedup semantics, corrupt/truncated file errors, lookup missing key, known fixture bytes from legacy `create_domain_cdb.py` format (accept equivalent cdb_make format).

- [ ] **Step 2: Run to fail** — `go test ./internal/cdb` → FAIL.

- [ ] **Step 3: Implement** cdb_make writer (2048-byte hash table, records, hash slots) and reader with checksum/final-table validation. Document value convention expected by patched `filter-database` (validate against engine fixture in Task 2/Task 3).

- [ ] **Step 4: Verify** — `go test ./internal/cdb -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/cdb && git commit -m "feat: Go CDB writer and reader for filter-database"
```

---

### Task 2: Protection state, domain/URL normalization, whitelist rendering

**Files:**
- Create: `internal/protection/state.go`, `internal/protection/render.go`, tests
- Modify: `internal/configstate/state.go` (add entities to `State` snapshots/restore)
- Test: `internal/protection/*_test.go`, `internal/configstate/state_test.go`

**Interfaces:**
- Consumes: M1 `configstate`.
- Produces:
  ```go
  type WhitelistEntry struct { ID int64; Domain, Note string; CreatedAt, UpdatedAt time.Time }
  type BlacklistEntry struct { ID int64; Kind, Value, Note string }
  type BlocklistSource struct { ID int64; URL string; Enabled bool; Sort int; LastStatus string }
  func NormalizeDomain(s string) (string, error)
  func NormalizeURLOrDomain(s string) (kind, value, host string, err error)
  func RenderWhitelist(entries []WhitelistEntry) ([]byte, error)
  func Precedence(domain string, wl []WhitelistEntry, bl []BlacklistEntry, cdb *cdb.Reader) Verdict
  ```
  `Verdict` contains `whitelisted|blacklisted_local|blacklisted_cdb|allowed` and explanation chain.

- [ ] **Step 1: Write failing tests** — valid/invalid domains (trailing dot, uppercase, wildcard/punycode as supported), URL host extraction, duplicate detection, whitelist render sorted/deterministic with header, subtree conflict badge data, restore snapshot round-trip, precedence order whitelist > local blacklist > CDB > allowed.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** state load/restore for protection entities, normalization, renderer and precedence helper. Keep local blacklist URL host in derived value for CDB merge but preserve original `value`/`kind`.

- [ ] **Step 4: Verify** — `go test ./internal/protection ./internal/configstate -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/protection internal/configstate && git commit -m "feat: protection state, whitelist renderer and precedence"
```

---

### Task 3: Safe CDB swap pipeline and typed helper operations

**Files:**
- Create: `internal/blocklist/swap.go`, `internal/blocklist/swap_test.go`, `internal/helper/ops_blocklist.go`
- Modify: `internal/helper/protocol.go`, `internal/helper/server.go`
- Test: `internal/helper/ops_blocklist_test.go`

**Interfaces:**
- Consumes: Task 1 CDB reader; engine checker/control from M2.
- Produces:
  ```go
  type SwapRequest struct {
      StagedCDB string
      TargetPath string   // /etc/unbound/db/blacklist.db
      PrevPath string     // blacklist.db.prev
      Probe func(ctx context.Context) error
      Now func() time.Time
  }
  type SwapResult struct { Swapped bool; RolledBack bool; Evidence string }
  func ValidateStaged(ctx context.Context, path string, minCount int, reader *cdb.Reader) error
  func SafeSwap(ctx context.Context, req SwapRequest, emit func(string)) (SwapResult, error)
  ```
  Helper ops: `cdb.validate`, `cdb.swap`, `cdb.rollback` (closed enum).

- [ ] **Step 1: Write failing tests** — validate rejects bad/truncated/under-min staging before any copy; success snapshots active to `.prev`, swaps atomically with fsync, calls probe; probe failure restores `.prev` exactly and returns RolledBack/evidence; failure writing staging leaves active untouched; existing `.prev` retention; permissions `unbound:unbound`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** ordered operations with same-dir temp + fsync + rename, explicit chown/mode, probe interface (fake in tests, real Unbound blocked/allowed probe in helper). Record evidence in `blocklist_runs`/events via callback; helper checks token/peer as M1.

- [ ] **Step 4: Verify** — `go test ./internal/blocklist ./internal/helper -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/blocklist internal/helper && git commit -m "feat: validate-before-swap CDB with prev fallback"
```

---

### Task 4: Protection CRUD APIs (whitelist + manual blacklist)

**Files:**
- Create: `internal/api/protection_handlers.go`, tests
- Modify: `internal/api/server.go`, `internal/audit/audit.go` usage
- Test: `internal/api/protection_test.go`

**Interfaces:**
- Consumes: Task 2 state; M1 draft revision concurrency.
- Produces endpoints from spec §10:
  - `GET/POST/PATCH/DELETE /api/whitelist[/{id}]`, `POST /api/whitelist/bulk`
  - `GET/POST/PATCH/DELETE /api/blacklist[/{id}]`, `POST /api/blacklist/bulk`

- [ ] **Step 1: Write failing tests** — CRUD bumps draft revision, stale `X-Draft-Revision` → 409, bulk paste parses lines, dedupe with per-line report, invalid entries rejected with line numbers, conflict flag when whitelist domain also in blacklist, URL and domain kind preserved, audit rows written, role middleware permits NOC not viewer, viewer read-only.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** handlers, validation and audit; never trigger apply from list edit; rendering happens in apply pipeline. Add state invalidation/query keys for UI.

- [ ] **Step 4: Verify** — `go test ./internal/api -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/api && git commit -m "feat: whitelist and manual blacklist APIs"
```

---

### Task 5: Blocklist source APIs and source snapshot

**Files:**
- Create: `internal/blocklist/fetch.go`, `internal/blocklist/normalize.go`, `internal/api/blocklist_handlers.go`, tests
- Modify: `internal/protection/state.go` (sources), `internal/configstate/state.go`
- Test: `internal/blocklist/fetch_test.go`, `internal/api/blocklist_test.go`

**Interfaces:**
- Consumes: Task 2/4.
- Produces:
  ```go
  type FetchResult struct { URL, FinalURL string; Body []byte; Bytes int; FetchedAt time.Time }
  func Fetch(ctx context.Context, url string, limit int64) (FetchResult, error)
  func NormalizeSource(data []byte) ([]string, []RejectedLine, error)
  ```
  Endpoints: `GET/POST/PATCH/DELETE /api/blocklist/sources[/{id}]`, `POST /api/blocklist/sources/{id}/test`.

- [ ] **Step 1: Write failing tests** — allowlisted HTTPS hosts only, size cap/truncation rejection, timeout/retry behavior with httptest, HTML/error-page detection, comments/blank/invalid lines reported, normalization/dedupe, source test returns status/latency/size without touching active state, test job/audit.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** scoped HTTP client (timeouts, redirect allowlist, max body), normalization and source CRUD. Source test is typed and bounded; never fetches during apply without explicit update job.

- [ ] **Step 4: Verify** — `go test ./internal/blocklist ./internal/api -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/blocklist internal/api internal/protection && git commit -m "feat: blocklist sources, fetch and normalization"
```

---

### Task 6: Blocklist update pipeline and job orchestration

**Files:**
- Create: `internal/blocklist/pipeline.go`, `internal/blocklist/validate.go`, tests
- Modify: `internal/helper/ops_blocklist.go`, `internal/api/blocklist_handlers.go`
- Test: `internal/blocklist/pipeline_test.go`, `internal/api/blocklist_job_test.go`

**Interfaces:**
- Consumes: Tasks 1–5; M1 jobs/events; Task 3 safe swap.
- Produces:
  ```go
  type RunOptions struct {
      Sources []BlocklistSource
      LocalBlacklist []BlacklistEntry
      SourceCachePath string // /var/lib/yasuradns/blocklist/source.norm
      StagingDir, CDBTarget, CDBPrev string
      MinDomains, MinBytes, AntiShrinkPct int
      Fetch bool
  }
  type RunSummary struct { SourceCount, DomainCount, PrevCount int; Rejected []string; Health string }
  func Run(ctx context.Context, opts RunOptions, emit func(string)) (RunSummary, error)
  ```
  Endpoint `POST /api/blocklist/update` → job; `POST /api/blocklist/sources/{id}/test` reuse fetch.

- [ ] **Step 1: Write failing tests** — full success order; failed source fetch keeps cached source snapshot/active CDB; min domains/bytes/HTML/anti-shrink rejects before build; local blacklist edits cause cached-source rebuild without refetch; trust.count/trust.txt written in staging; swap failure falls back and reports job failure; run summary/log/events persisted; idempotent temp cleanup.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** pipeline stages with job log streaming, atomic staging files, source cache metadata, validation, CDB build via Task 1, safe swap via Task 3, probe after swap, persistence of `blocklist_runs` and events. Local-only apply path rebuilds from cache without network.

- [ ] **Step 4: Verify** — `go test ./internal/blocklist ./internal/api -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/blocklist internal/api internal/helper && git commit -m "feat: blocklist update job with validation and rollback"
```

---

### Task 7: Trust DB+ lookup and capped keyword search job

**Files:**
- Create: `internal/api/trust_handlers.go`, tests
- Modify: `internal/helper/ops_blocklist.go` if helper needed for CDB read/search
- Test: `internal/api/trust_test.go`

**Interfaces:**
- Consumes: `protection.Precedence`, CDB reader, `trust.txt` snapshot.
- Produces endpoints:
  - `GET /api/trust/lookup?domain=` → `{verdict, chain[], cdb_hit, local..., whitelist...}`
  - `POST /api/trust/search` → job with capped streamed results (`GET /api/jobs/{id}/stream`), max results/timeout in job params.

- [ ] **Step 1: Write failing tests** — exact lookup O(1) and correct precedence/explanation; keyword search matches case-insensitive substrings with cap, timeout/cancel, and does not load huge file into memory; special chars safely handled; job result summary persisted; viewer allowed read but search job respects role.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** lookup via CDB + local state; keyword search streaming `trust.txt` line scanner with context cancellation/limit; emit incremental job lines; never introduce shell/grep execution.

- [ ] **Step 4: Verify** — `go test ./internal/api ./internal/protection -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/api internal/helper && git commit -m "feat: Trust DB exact lookup and capped keyword search"
```

---

### Task 8: Protection and Trust DB UI screens

**Files:**
- Create: `web/src/routes/whitelist.tsx`, `web/src/routes/blacklist.tsx`, `web/src/routes/blocklist-sources.tsx`, `web/src/routes/trust.tsx`
- Create: `web/src/components/protection/{DomainTable,BulkPasteDialog,ConflictBadge,SourceForm,RunLog,TrustVerdict}.tsx`
- Modify: `web/src/router.tsx`, navigation shell
- Test: Vitest component tests + `web/e2e/protection.spec.ts`

**Interfaces:**
- Consumes: APIs from Tasks 4–7; M1 pending tray/apply dialog/job log/diff.
- Produces: real routes/sidebar entries with Indonesian labels: **Whitelist**, **Blacklist**, **Sumber Blocklist**, **DB Trust+**.

- [ ] **Step 1: Write failing component tests** — conflict badge rendered, bulk paste per-line errors, source test result state, verdict chain and keyword search cap display.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** screens: whitelist/blacklist tables with search, bulk paste, duplicate/conflict badges, export, edit through draft tray; blacklist "Bangun & terapkan" runs job with live log and counts/health/previous-CDB note; sources enable/reorder/test/add with status/latency/size and validation explanation; Trust DB instant verdict + streaming keyword results. Ensure no CDN and all states (empty/loading/error) covered.

- [ ] **Step 4: Verify** — `cd web && npm test && npm run build`.

- [ ] **Step 5: Commit**

```bash
git add web && git commit -m "feat: protection and Trust DB screens"
```

---

### Task 9: End-to-end protection flow and docs

**Files:**
- Create: `web/e2e/protection.spec.ts` (or extend existing)
- Modify: `docs/runbook.md`, `README.md` (CDB operations/retention/fallback)

**Interfaces:**
- Consumes: everything above, M1 dev server with simulated env.

- [ ] **Step 1: Write E2E** — login → Whitelist add/bulk → conflict badge → diff → apply → applied; Blacklist add domain+URL → Build & apply job success; simulate source failure/invalid anti-shrink → job fails and active CDB stays; Trust DB lookup shows whitelist precedence; keyword search results cap.

- [ ] **Step 2: Run to fail** — `cd web && npm run e2e` (new spec fails until wiring/data-testids added).

- [ ] **Step 3: Implement** missing test IDs/states and dev fixtures; document CDB sizes/retention and rollback commands.

- [ ] **Step 4: Verify** — full commands:

```bash
go build ./... && go vet ./... && go test ./...
cd web && npm test && npm run build && npm run e2e
bash -n install.sh
```

- [ ] **Step 5: Commit**

```bash
git add web docs README.md && git commit -m "test: protection e2e and blocklist rollback docs"
```

---

## Self-Review

- **Spec coverage:** §8.2 whitelist/blacklist/sources state + render; §8.3 apply integration; §8.4 CDB build/validation snapshot/trust files/validate-before-swap/prev fallback/post-swap probe/evidence; §8.5 trust keyword search; §9 tables; §10 endpoints; §11 screens; §15 tests.
- **Failure modes covered:** invalid/HTML source, anti-shrink, validate before swap, post-swap fallback/evidence, duplicate/URL handling, CDB hot remap format, precedence, capped search.
- **Not in M3:** TProxy/bloomfilter/options (M4), security/maintenance (M5), metrics (M6), migration (M7).

**Definition of done:** all protection/blocklist/Trust APIs and screens work through draft→apply; CDB swap safely validates and falls back; whitelist precedence is tested; e2e and full suite pass.
