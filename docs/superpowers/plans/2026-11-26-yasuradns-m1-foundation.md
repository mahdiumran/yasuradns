# YasuraDNS v2 M1 — Foundation & Apply Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the first working vertical slice of the new YasuraDNS control plane: a Go binary behind nginx with session auth, a draft→diff→apply pipeline, version history, and one real screen (Lamanlabuh) proving the whole path end to end.

**Architecture:** Go 1.25 serves a JSON API and an embedded React SPA on `127.0.0.1:8090`; nginx terminates TLS on `:40443`. SQLite is the source of truth. A root helper on a Unix socket performs typed privileged operations. Apply renders Unbound config deterministically, validates with `unbound-checkconf`, swaps files atomically, reloads or restarts Unbound, probes, and rolls back on failure. This plan builds the pipeline and proves it with Lamanlabuh; later milestones add the other screens on the same rails.

**Tech Stack:** Go 1.25 (stdlib `net/http`, `modernc.org/sqlite`, `golang.org/x/crypto`, `github.com/miekg/dns`, `gopkg.in/yaml.v3` only if needed), React 19 + TypeScript + Vite 7 + Tailwind CSS 4 + Radix/shadcn pattern, TanStack Router/Query/Table, Zod, React Hook Form, uPlot, lucide-react, Sonner, cmdk, Vitest, Playwright.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md`

## Scope

This plan covers **Milestone 1 only**: repository skeleton, config, database, auth/sessions/CSRF, state + revisions, renderer, diff, apply engine (with rollback), helper transport, jobs/SSE, the M1 API, the app shell, login, dashboard, Lamanlabuh, pending tray/apply/diff/history, a Playwright E2E, and deploy artifacts. Lamanlabuh is the vertical slice: it exercises restart/reload classification (module-config comes with it), versioning, and rollback.

Milestones 2–7 (Unbound engine/supervision, protection/blocklist, DNS config + TProxy + bloomfilter, security + maintenance, monitoring, migration/cutover) are separate plans listed at the end as the roadmap; each plan carries its own task-level detail. All confirmed requirements (including maintenance, security, TProxy, bloomfilter, migration `--yes`) are in scope for the initial release; network/IP/IPv6 interface/alias settings are not required. The master index is `2026-12-22-yasuradns-v2-master-roadmap.md`.

## Global Constraints

- Go 1.25, module name `yasuradns`, `CGO_ENABLED=0`; frontend is a static build embedded with `go:embed`.
- Runtime paths: DB `/var/lib/yasuradns/yasuradns.db`; helper socket `/run/yasuradns/helper.sock`; staging `/var/lib/yasuradns/staging`; versions `/var/lib/yasuradns/versions`; Unbound `/etc/unbound`; CDB `/etc/unbound/db/blacklist.db`; client sets `/etc/client_set` and `/etc/client6_set`.
- Serving: nginx owns the configured public TLS listener (default `:40443`, cert `/etc/nginx/ssl/yasuradns.crt`) and proxies to `127.0.0.1:8090`. The Go app binds loopback only.
- Session cookie name `yasuradns_session`; `HttpOnly`, `SameSite=Strict`, `Path=/`; `Secure` unless dev mode.
- UI language is Indonesian. All fonts/icons/charts bundled; no CDN requests.
- No `sh -c`, no command strings built from user input. Privileged work is typed helper operations. `systemctl` is `/usr/bin/systemctl` on these images.
- Scope split: M1 builds the pipeline, not every feature. All legacy features (maintenance, security, TProxy, bloomfilter, stats, migration) are planned in M2–M7 and are part of the initial release; network/IP/IPv6 interface/alias settings are explicitly not required now. Use the shared schema/API/helper contracts in the master roadmap so later milestones extend M1 without renaming things.
- Verification commands: `go test ./...`, `go vet ./...`, `cd web && npm test`, `cd web && npm run build`, `cd web && npm run e2e`.
- Commits: one per task, conventional messages, after tests pass.

## Review Focus

These are the failure modes most likely to bite, and each gets a test in the task that owns the code:

1. **No-op apply** must never reload or restart Unbound (Task 10).
2. **Failed `unbound-checkconf` or reload** must leave the currently serving config untouched and report failure (Task 10).
3. **Stale draft writes** must return 409, never overwrite a newer edit (Task 14).
4. **Startup-only changes without confirmation** must be refused (422), never applied silently (Task 14 + Task 10 classification).
5. **Rollback** must replay the old logical state so the DB and rendered files agree afterwards (Task 10 + Task 14).
6. **First apply on an unmanaged box** must refuse to overwrite a hand-written `/etc/unbound/unbound.conf` (no import exists until M7), so M1 cannot silently drop the legacy includes (Task 10).

---

## File Structure

```
yasuradns/
├── go.mod
├── Makefile
├── README.md
├── cmd/yasuradns/main.go              serve | helper | hashpw subcommands; --dev mode
├── internal/
│   ├── config/config.go           flags + env → Config
│   ├── db/db.go                   open + migrate
│   ├── db/migrations/0001_init.sql
│   ├── auth/password.go           argon2id, bcrypt, apr1 verify
│   ├── auth/sessions.go           session store
│   ├── auth/csrf.go               token derive/compare
│   ├── auth/login_guard.go        lockout
│   ├── httpx/json.go              {data,meta} / problem+json
│   ├── httpx/middleware.go        headers, recover, body limit, request id
│   ├── configstate/state.go       State types + load/restore
│   ├── configstate/revisions.go   counters + revision rows
│   ├── render/paths.go            root-relative paths
│   ├── render/render.go           Render(in, paths) map[string][]byte
│   ├── render/unbound.go
│   ├── render/lamanlabuh.go
│   ├── render/moduleconfig.go
│   ├── render/activation.go       reload vs restart classification
│   ├── diff/diff.go               unified diff per file
│   ├── apply/env.go               Env interface + LocalEnv + SimulatedEnv
│   ├── apply/apply.go             Runner: render→check→swap→activate→probe→rollback
│   ├── helper/protocol.go         frames + payloads
│   ├── helper/server.go           UDS server, peer uid + token, one apply at a time
│   ├── helper/client.go           implements apply.Runner
│   ├── jobs/manager.go            persisted jobs + log lines
│   ├── jobs/stream.go             subscriber fan-out
│   ├── audit/audit.go             write/list audit rows
│   ├── api/server.go              Deps + Routes
│   ├── api/auth_handlers.go
│   ├── api/config_handlers.go
│   ├── api/lamanlabuh_handlers.go
│   └── webui/embed.go             //go:embed dist
├── systemd/yasuradns.service
├── systemd/yasuradns-helper.service
├── nginx/yasuradns.conf
├── install.sh
├── docs/runbook.md
├── web/
│   ├── package.json
│   ├── vite.config.ts
│   ├── tsconfig.json
│   ├── index.html
│   ├── playwright.config.ts
│   ├── e2e/m1.spec.ts
│   └── src/
│       ├── main.tsx
│       ├── router.tsx
│       ├── styles/tokens.css
│       ├── styles/index.css
│       ├── lib/api.ts
│       ├── lib/api.test.ts
│       ├── lib/sse.ts
│       ├── lib/queries.ts
│       ├── components/ui/{button,input,card,label,spinner,badge,dialog,table,switch}.tsx
│       ├── components/shell/{Sidebar,Topbar,ThemeToggle,PendingTray,UserMenu}.tsx
│       ├── components/config/{ApplyDialog,DiffView,VersionList}.tsx
│       ├── components/jobs/JobLogDialog.tsx
│       └── routes/{__root,login,index,lamanlabuh,config-history,account}.tsx
└── internal/webui/dist/index.html  placeholder until first web build
```

---

### Task 1: Scaffold the module and buildable skeleton

**Files:**
- Create: `go.mod`, `.gitignore`, `Makefile`, `README.md`
- Create: `cmd/yasuradns/main.go`
- Create: `internal/webui/embed.go`, `internal/webui/dist/index.html`
- Test: `internal/webui/embed_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces: `webui.Dist() fs.FS` returning the embedded build; `main` builds and prints a version line.

- [ ] **Step 1: Initialise the repo**

```bash
cd /root/opencode/yasuradns
git init -b main
```

Create `.gitignore` with `bin/`, `web/node_modules/`, `web/test-results/`,
`web/playwright-report/`, `*.db`, `*.db-wal`, `*.db-shm`, `/tmp/`. Do **not**
ignore `internal/webui/dist/` — the `go:embed` build needs it from a clean
clone, and the plan commits the built SPA output.

- [ ] **Step 2: Write the failing embed test**

```go
// internal/webui/embed_test.go
func TestDistContainsPlaceholderIndex(t *testing.T) {
    b, err := fs.ReadFile(Dist(), "index.html")
    if err != nil { t.Fatal(err) }
    if !strings.Contains(string(b), "yasuradns-placeholder") { t.Fatalf("unexpected index: %s", b) }
}
```

- [ ] **Step 3: Run it and see it fail**

Run: `go test ./internal/webui`
Expected: FAIL (`undefined: Dist`).

- [ ] **Step 4: Implement**

`go.mod`:

```
module yasuradns

go 1.25
```

`internal/webui/embed.go`:

```go
package webui

import (
    "embed"
    "io/fs"
)

//go:embed dist
var files embed.FS

// Dist returns the embedded SPA build root.
func Dist() fs.FS {
    sub, err := fs.Sub(files, "dist")
    if err != nil { panic(err) }
    return sub
}
```

`internal/webui/dist/index.html` must contain the literal `yasuradns-placeholder` and a note that `npm run build` replaces it.

`cmd/yasuradns/main.go`: `func main()` prints `yasuradns dev` for now; real subcommand parsing arrives in Task 2.

`Makefile` targets: `build` (`CGO_ENABLED=0 go build -o bin/yasuradns ./cmd/yasuradns`), `test` (`go test ./...`), `web` (`cd web && npm run build`), `fmt` (`gofmt -w .`).

- [ ] **Step 5: Verify**

Run: `go build ./... && go vet ./... && go test ./...`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add . && git commit -m "chore: scaffold yasuradns module and embed placeholder"
```

---

### Task 2: Runtime configuration and dev mode

**Files:**
- Create: `internal/config/config.go`
- Test: `internal/config/config_test.go`
- Modify: `cmd/yasuradns/main.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  ```go
  type Config struct {
      Listen       string // default "127.0.0.1:8090"
      DBPath       string // default "/var/lib/yasuradns/yasuradns.db"
      Root         string // "" in production; temp dir in dev
      HelperSocket string // default "/run/yasuradns/helper.sock"
      Dev          bool
      Version      string
  }
  func Parse(args []string, getenv func(string) string) (Config, error)
  ```
  Flags: `--listen`, `--db`, `--root`, `--dev`, `--helper-socket`. Env fallbacks: `YASURADNS_LISTEN`, `YASURADNS_DB`, `YASURADNS_ROOT`, `YASURADNS_HELPER_SOCKET`.

- [ ] **Step 1: Write the failing tests**

```go
func TestParseDefaults(t *testing.T) {
    cfg, err := Parse(nil, func(string) string { return "" })
    if err != nil { t.Fatal(err) }
    if cfg.Listen != "127.0.0.1:8090" || cfg.DBPath != "/var/lib/yasuradns/yasuradns.db" { t.Fatalf("%+v", cfg) }
    if cfg.HelperSocket != "/run/yasuradns/helper.sock" || cfg.Dev { t.Fatalf("%+v", cfg) }
}

func TestParseDevRequiresRoot(t *testing.T) {
    if _, err := Parse([]string{"--dev"}, func(string) string { return "" }); err == nil {
        t.Fatal("expected error: --dev requires --root")
    }
}
```

Also: `TestParseFlagsOverrideEnv`, `TestParseRejectsUnknownArg`.

- [ ] **Step 2: Run to see failures** — `go test ./internal/config` → FAIL.

- [ ] **Step 3: Implement `Parse`** using `flag.NewFlagSet("yasuradns", flag.ContinueOnError)`, env fallback applied before parsing, `--dev` validation, and absolute-path requirement for `--root` when dev.

- [ ] **Step 4: Wire `serve` in `cmd/yasuradns/main.go`**: `os.Args[1]` switch (`serve`, `helper`, `hashpw`); unknown → usage exit 2. `serve` parses flags, logs the config, and returns; real server arrives in Task 13.

- [ ] **Step 5: Verify** — `go test ./internal/config ./cmd/yasuradns` → PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/config cmd/yasuradns && git commit -m "feat: runtime config with dev mode"
```

---

### Task 3: SQLite open and migration

**Files:**
- Create: `internal/db/db.go`, `internal/db/migrations/0001_init.sql`
- Test: `internal/db/db_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces: `func Open(path string) (*sql.DB, error)`, `func Migrate(ctx context.Context, db *sql.DB) error`, `func OpenAndMigrate(ctx context.Context, path string) (*sql.DB, error)`.

- [ ] **Step 1: Write the failing tests**

```go
func TestOpenAndMigrateCreatesCoreTables(t *testing.T) {
    db := openTemp(t)
    for _, table := range []string{"users","sessions","login_attempts","audit",
        "settings","config_revisions","drift_state","lamanlabuh_ips",
        "jobs","job_logs","events","schema_migrations"} {
        var n int
        if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil { t.Fatal(err) }
        if n != 1 { t.Fatalf("missing table %s", table) }
    }
}

func TestMigrateIsIdempotent(t *testing.T) { /* call twice, no error */ }
func TestOpenUsesWALAndForeignKeys(t *testing.T) { /* PRAGMA journal_mode == wal; foreign_keys == 1 */ }
```

Also `TestOpenCreatesParentDirectory`.

- [ ] **Step 2: Run to fail** — `go test ./internal/db` → FAIL.

- [ ] **Step 3: Write `0001_init.sql`** with the full schema from the spec §9: `users` (role `superuser|noc|viewer`, `totp_enabled`, `totp_secret_enc`), `sessions`, `recovery_codes`, `login_attempts` (incl. `username`), `audit`, `settings`, `config_revisions`, `drift_state`, `whitelist_entries`, `blacklist_local`, `blocklist_sources`, `blocklist_runs`, `clients`, `lamanlabuh_ips`, `forwarder_zones`, `parent_resolvers`, `hosts_entries`, `inspector_favorites`, `bloomfilter_zones`, `fail2ban_whitelist`, `metrics_samples`/`metrics_rollup` (incl. allowed, recursion, dnssec, tcp/udp, response percentiles, live_clients), `jobs`, `job_logs`, `events`, `import_reports`, `schema_migrations`. Use `STRICT` tables where practical; `settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)`. Seed `settings` with `draft_revision` = `0`, `applied_revision` = `0`, `dnssec` = `yes`, `safesearch` = `no`, `do_ip6` = `yes`, `web_port` = `40443`, `ssh_port` = `22`, `tproxy_enabled` = `no`, `extended_statistics` = `yes`, `bloomfilter_size` = `256m`, `bloomfilter_interval` = `86400`, `bloomfilter_threshold` = `200`, `bloomfilter_ratelimit` = `1000`.

- [ ] **Step 4: Implement** `Open` (`modernc.org/sqlite`, driver name `sqlite`, `?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)`, `PRAGMA journal_mode=WAL`, `os.MkdirAll` parent) and `Migrate` (embedded `migrations/*.sql` sorted by filename, one transaction per file, insert into `schema_migrations`).

- [ ] **Step 5: Verify** — `go test ./internal/db` → PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/db && git commit -m "feat: sqlite schema and migrations"
```

---

### Task 4: Password hashing and legacy verification

**Files:**
- Create: `internal/auth/password.go`
- Test: `internal/auth/password_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  ```go
  func Hash(password string) (string, error)       // argon2id PHC string
  func Verify(hash, password string) (bool, error) // argon2id | bcrypt | $apr1$
  func NeedsRehash(hash string) bool               // true for bcrypt/apr1/old params
  ```

- [ ] **Step 1: Generate the legacy fixtures**

```bash
openssl passwd -apr1 -salt testsalt test123
# copy the $apr1$... output into the test
php -r 'echo password_hash("test123", PASSWORD_DEFAULT), "\n";' 2>/dev/null || htpasswd -bnBC 10 "" test123 | tr -d ':\n'
```

- [ ] **Step 2: Write the failing tests**

```go
func TestHashVerifyRoundTrip(t *testing.T) { /* Hash("test123"); Verify ok; Verify("wrong") false */ }
func TestHashIsSalted(t *testing.T)          { /* two Hash calls differ, both verify */ }
func TestVerifyBcryptLegacy(t *testing.T)    { /* fixture from php/htpasswd */ }
func TestVerifyAPR1Legacy(t *testing.T)      { /* fixture from openssl */ }
func TestNeedsRehash(t *testing.T)           { /* argon2id current=false; bcrypt=true; apr1=true */ }
func TestVerifyRejectsMalformed(t *testing.T){ /* returns false, nil */ }
```

- [ ] **Step 3: Run to fail** — `go test ./internal/auth` → FAIL.

- [ ] **Step 4: Implement**

- Argon2id: `time=3, memory=64*1024, threads=2, keyLen=32`, 16-byte random salt, PHC `$argon2id$v=19$m=65536,t=3,p=2$<b64salt>$<b64hash>`.
- bcrypt: `golang.org/x/crypto/bcrypt.CompareHashAndPassword`.
- APR1: port the algorithm (md5-based; same as Apache) with constant-time compare.
- `NeedsRehash`: true unless prefix is `$argon2id$` with the current parameters.

- [ ] **Step 5: Verify** — `go test ./internal/auth` → PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/auth && git commit -m "feat: password hashing with legacy hash verification"
```

---

### Task 5: Sessions, CSRF, and login lockout

**Files:**
- Create: `internal/auth/sessions.go`, `internal/auth/csrf.go`, `internal/auth/login_guard.go`
- Test: `internal/auth/sessions_test.go`, `internal/auth/csrf_test.go`, `internal/auth/login_guard_test.go`

**Interfaces:**
- Consumes: `*sql.DB` from Task 3.
- Produces:
  ```go
  type Session struct {
      ID int64; UserID int64; Username, Role string
      Token string; ExpiresAt time.Time
  }
  type Store struct { DB *sql.DB; Now func() time.Time; TTL time.Duration }
  func (s *Store) Create(ctx context.Context, userID int64, ip, ua string) (Session, error)
  func (s *Store) Lookup(ctx context.Context, token string) (Session, error)
  func (s *Store) Revoke(ctx context.Context, token string) error
  func (s *Store) RevokeUser(ctx context.Context, userID int64) error

  func CSRFToken(sessionToken string, secret []byte) string
  func ValidCSRF(sessionToken, got string, secret []byte) bool

  type Guard struct { DB *sql.DB; Now func() time.Time; Max int; Window time.Duration }
  func (g *Guard) Locked(ctx context.Context, ip string) (bool, error)
  func (g *Guard) Record(ctx context.Context, ip string, ok bool) error
  ```
  Token = 32 random bytes, base64url; stored as SHA-256 hex. Sliding expiry: `Lookup` extends when less than half the TTL remains and updates `last_seen_at`.

- [ ] **Step 1: Write failing tests** — `TestCreateLookupSession`, `TestLookupExpiredSessionFails`, `TestRevokeSession`, `TestRevokeUserInvalidatesAll`, `TestCSRFRoundTripAndMismatch`, `TestGuardLocksAfterFiveFailures`, `TestGuardResetsWindow`.

- [ ] **Step 2: Run to fail** — `go test ./internal/auth` → FAIL.

- [ ] **Step 3: Implement** the three files. Use `crypto/subtle.ConstantTimeCompare` for CSRF. Guard queries `login_attempts` within the window.

- [ ] **Step 4: Verify** — PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/auth && git commit -m "feat: session auth, csrf tokens, login lockout"
```

---

### Task 6: HTTP kit (envelopes, problems, middleware)

**Files:**
- Create: `internal/httpx/json.go`, `internal/httpx/problem.go`, `internal/httpx/middleware.go`
- Test: `internal/httpx/httpx_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces:
  ```go
  func WriteData(w http.ResponseWriter, status int, data any, meta any)
  func WriteProblem(w http.ResponseWriter, status int, code, detail string)
  func Middleware(next http.Handler) http.Handler // request id, recover, headers, body limit
  func LimitBody(n int64) func(http.Handler) http.Handler
  ```
  Success: `{"data":...,"meta":{...}}`. Problem: `application/problem+json` with `{type,title,status,code,detail}`.

- [ ] **Step 1: Write failing tests** — `TestWriteDataEnvelope`, `TestWriteProblemShape`, `TestRecoverReturns500`, `TestBodyLimitReturns413`, `TestSecurityHeadersPresent` (CSP contains `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`), `TestRequestIDHeader`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement**, with `http.MaxBytesReader` (default 4 MiB) and a per-request ID (random hex) in context + `X-Request-Id`.

- [ ] **Step 4: Verify.**

- [ ] **Step 5: Commit**

```bash
git add internal/httpx && git commit -m "feat: json envelopes, problem details, http middleware"
```

---

### Task 7: Logical state, snapshots, revisions

**Files:**
- Create: `internal/configstate/state.go`, `internal/configstate/revisions.go`
- Test: `internal/configstate/state_test.go`

**Interfaces:**
- Consumes: `*sql.DB`.
- Produces:
  ```go
  type LamanlabuhIP struct { ID int64; IP, Family string; Enabled bool; Sort int }
  type State struct {
      Settings   map[string]string `json:"settings"`
      Lamanlabuh []LamanlabuhIP    `json:"lamanlabuh"`
  }
  func Load(ctx context.Context, db *sql.DB) (State, error)
  func Snapshot(ctx context.Context, db *sql.DB) (State, error) // alias of Load, stable ordering
  func Restore(ctx context.Context, db *sql.DB, s State) error  // replaces entity tables
  func DraftRevision(ctx context.Context, db *sql.DB) (int64, error)
  func AppliedRevision(ctx context.Context, db *sql.DB) (int64, error)
  func BumpDraft(ctx context.Context, db *sql.DB) (int64, error)
  func SetApplied(ctx context.Context, db *sql.DB, rev int64) error
  func CreateRevision(ctx context.Context, db *sql.DB, rev int64, stateJSON, filesJSON []byte, sha256 string, actorID int64, note string) (int64, error)
  func ListRevisions(ctx context.Context, db *sql.DB, limit int) ([]Revision, error)
  func GetRevision(ctx context.Context, db *sql.DB, id int64) (Revision, error)
  type Revision struct { ID, Revision int64; ActorID int64; Note, Status string; StateJSON, FilesJSON []byte; SHA256 string; CreatedAt, AppliedAt time.Time }
  ```
  `Load` returns `Settings` with at least `draft_revision`, `applied_revision`, `dnssec` (`yes`/`no`), `safesearch` (`yes`/`no`).

- [ ] **Step 1: Write failing tests** — `TestRestoreReplacesLamanlabuh`, `TestSnapshotIsStableJSON` (marshal twice equal), `TestBumpDraftIsMonotonic`, `TestCreateAndGetRevision`, `TestListRevisionsNewestFirst`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** with transactions; `Restore` deletes `lamanlabuh_ips` and inserts from the snapshot, and upserts `settings` (never deletes unknown future keys). Sort snapshots by `sort,id`.

- [ ] **Step 4: Verify.**

- [ ] **Step 5: Commit**

```bash
git add internal/configstate && git commit -m "feat: config state snapshots and revisions"
```

---

### Task 8: Deterministic Unbound renderer

**Files:**
- Create: `internal/render/paths.go`, `internal/render/render.go`, `internal/render/unbound.go`, `internal/render/lamanlabuh.go`, `internal/render/moduleconfig.go`, `internal/render/activation.go`
- Create: `internal/render/testdata/*.golden`
- Test: `internal/render/render_test.go`, `internal/render/activation_test.go`

**Interfaces:**
- Consumes: `configstate.State`.
- Produces:
  ```go
  type Paths struct { Root string }
  func (p Paths) UnboundConf() string
  func (p Paths) LamanlabuhConf() string
  func (p Paths) ModuleConfigConf() string
  func (p Paths) CustomSnippetConf() string

  func Render(s configstate.State, p Paths) (map[string][]byte, error) // keys are absolute paths

  type Activation struct { Kind string; Reasons []string } // "none"|"reload"|"restart"
  func Classify(oldState, newState configstate.State) (Activation, error)
  ```

- [ ] **Step 1: Write failing tests**

```go
func TestRenderUsesRootRelativeIncludes(t *testing.T) {
    // Root "/tmp/stage" → unbound.conf contains include: "/tmp/stage/etc/unbound/lamanlabuh.conf"
}
func TestRenderLamanlabuhAAndAAAA(t *testing.T) {
    // two IPs → exactly two local-data lines with A then AAAA, sorted
}
func TestRenderModuleConfigMatrix(t *testing.T) {
    // dnssec=yes,safesearch=no  → "validator iterator"
    // dnssec=no,safesearch=no   → "iterator"
    // dnssec=yes,safesearch=yes → "respip validator iterator"
    // dnssec=no,safesearch=yes  → "respip iterator"
}
func TestRenderIsDeterministic(t *testing.T) { /* two calls byte-equal */ }
func TestRenderRejectsInvalidIP(t *testing.T) { /* error, no map */ }
func TestRenderWritesStaticHeader(t *testing.T) { /* "# GENERATED BY YASURADNS CONTROL PLANE" and NO "revision:" line */ }
func TestClassify(t *testing.T) {
    // lamanlabuh-only change → reload
    // dnssec flip → restart with reason "dnssec"
    // identical state → none
    // only draft_revision/applied_revision differ → none
}
```

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** the renderer. `unbound.conf` in M1 contains only: remote-control block, server skeleton with `directory`, `do-ip6`, `module-config` include, `lamanlabuh` include, `panel-custom` include, and the `blacklist.` apex local-zone/local-data lines (same as today, minus features not yet rendered). Keep the golden file authoritative and copy the exact directive values from `manage/conf/unbound.conf` for what is included. `lamanlabuh.go` emits `local-data: "blacklist. 60 IN A <ip>"` / `AAAA`, sorted v4 then v6. `moduleconfig.go` emits the four-case matrix. `activation.go`: ignore
`draft_revision` and `applied_revision` when comparing settings; return
`none` when the states are otherwise equal; return `restart` when `dnssec`,
`safesearch`, `module-config`, cache sizes, logging, or listener settings
change; `reload` for entity-only changes. The header is static (no revision
line) so equal state produces byte-equal files.

- [ ] **Step 4: Verify** — PASS, and `go vet ./...`.

- [ ] **Step 5: Commit**

```bash
git add internal/render && git commit -m "feat: deterministic unbound renderer and activation classification"
```

---

### Task 9: Unified diff for preview

**Files:**
- Create: `internal/diff/diff.go`
- Test: `internal/diff/diff_test.go`

**Interfaces:**
- Consumes: `map[string][]byte` old/new.
- Produces:
  ```go
  type FileDiff struct {
      Path, Status, Patch string // status: added|removed|changed|unchanged
      Added, Removed int
  }
  func Between(oldSet, newSet map[string][]byte) []FileDiff // sorted by path
  ```

- [ ] **Step 1: Write failing tests** — `TestBetweenAddedRemovedChanged`, `TestBetweenSortsPaths`, `TestBetweenCountsLines`, `TestBetweenIgnoresUnchanged`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** with `github.com/pmezard/go-difflib/difflib.UnifiedDiff` (add the dependency).

- [ ] **Step 4: Verify.**

- [ ] **Step 5: Commit**

```bash
git add internal/diff go.mod go.sum && git commit -m "feat: config diff preview"
```

---

### Task 10: Apply engine with verification and rollback

**Files:**
- Create: `internal/apply/env.go`, `internal/apply/env_simulated.go`, `internal/apply/apply.go`
- Test: `internal/apply/apply_test.go`

**Interfaces:**
- Consumes: `render`, `configstate`, `diff`.
- Produces:
  ```go
  type Env interface {
      ReadFile(path string) ([]byte, error)
      WriteFileAtomic(path string, data []byte, mode os.FileMode) error
      Remove(path string) error
      MkdirAll(path string) error
      Run(ctx context.Context, name string, args ...string) (string, error)
      Probe(ctx context.Context, domain string, qtype uint16) ([]string, error)
      Now() time.Time
  }

  type Request struct {
      Revision         int64
      State            configstate.State
      PreviousState    configstate.State // state of the applied revision
      RestartConfirmed bool
      Paths            render.Paths
  }
  type Step struct { Name, Status, Detail string; DurationMS int64 }
  type Result struct {
      Revision int64; Activation string; Files []string
      Steps []Step; RolledBack bool; Health string
  }
  type Runner interface {
      Apply(ctx context.Context, req Request, emit func(Step)) (Result, error)
  }

  type Options struct {
      CheckconfBin, ControlBin, SystemctlBin string
      StagingDir                             string
      BlockedProbeDomain, AllowedProbeDomain string
      StrictAllowedProbe                     bool
      AllowTakeover                          bool // dev/simulated only
      Now                                    func() time.Time
  }

  func New(env Env, opts Options) *Service // *Service implements Runner
  ```
  `SimulatedEnv` (in the same file) writes to a temp root, records commands, and returns configured probe answers; `LocalEnv` uses the real filesystem/commands.

- [ ] **Step 1: Write failing tests** — `TestApplyHappyReload`, `TestApplyNoOpDoesNotReload`, `TestApplyCheckconfFailureWritesNothing`, `TestApplyWriteFailureRollsBack`, `TestApplyBlockedProbeMismatchRollsBack`, `TestApplySkipsBlockedProbeWhenUnconfigured`, `TestApplyAllowedProbeIsSoftWarning`, `TestApplyStrictAllowedProbeFailureRollsBack`, `TestApplyRestartRequiredNeedsConfirmation`, `TestApplyRestartWhenConfirmed`, `TestApplyRollbackRestoresBytes`, `TestApplyRefusesUnmanagedConfig`.

  Key assertions: no-op → `Activation=="none"`, zero `unbound-control reload`/`systemctl restart` calls; checkconf failure → no `WriteFileAtomic` calls; blocked mismatch → files restored byte-identical and `RolledBack==true`; restart without confirm → error `restart_confirmation_required`; M1 default with no `BlockedProbeDomain` → `Health=="skipped"`; an existing `/etc/unbound/unbound.conf` without the generated header and `!AllowTakeover` → error `unmanaged_config_present`, zero writes.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement**

  1. Read the current `unbound.conf`. If it exists, is non-empty, lacks the
     `# GENERATED BY YASURADNS CONTROL PLANE` header, and `!AllowTakeover` →
     return `unmanaged_config_present` before rendering or writing. The API
     surfaces this as 409 with "konfigurasi lama terdeteksi; impor diperlukan".
  2. `activation, err := render.Classify(req.PreviousState, req.State)`; if `none` → return `Result{Activation:"none"}` without touching anything.
  3. If `activation.Kind == "restart"` and `!RestartConfirmed` → typed error `restart_confirmation_required` with the reasons.
  4. Render the staging tree with `render.Paths{Root: stagingDir}` and write every file under it; run `unbound-checkconf <stagingDir>/etc/unbound/unbound.conf`.
  5. Render the production tree with `req.Paths`; snapshot the current files (`ReadFile` each managed path, tolerate `fs.ErrNotExist`).
  6. Write each production file atomically.
  7. Activate: `unbound-control reload` or `/usr/bin/systemctl restart unbound` (the helper runs as root; no sudo).
  8. Health: when `Options.BlockedProbeDomain` is set and a lamanlabuh A exists, the probe must return that IP (hard failure otherwise); `Options.AllowedProbeDomain` (`example.com`) failure is a warning unless `Options.StrictAllowedProbe`; if neither is configured, `Health="skipped"`.
  9. On any failure after step 6: rewrite the snapshot, re-activate, return the error with `RolledBack=true` and the original step detail.
  10. Emit a `Step` for each stage (`guard`, `render`, `validate`, `snapshot`, `write`, `activate`, `probe`).

- [ ] **Step 4: Verify** — PASS with `-race`.

- [ ] **Step 5: Commit**

```bash
git add internal/apply && git commit -m "feat: apply engine with checkconf, probes and rollback"
```

---

### Task 11: Helper protocol, Unix socket, and client

**Files:**
- Create: `internal/helper/protocol.go`, `internal/helper/server.go`, `internal/helper/client.go`, `internal/helper/ops.go`
- Test: `internal/helper/helper_test.go`

**Interfaces:**
- Consumes: `apply.Runner` (helper-side service constructed with `LocalEnv`).
- Produces:
  ```go
  type Frame struct {
      Type   string          `json:"type"`   // "step"|"log"|"result"|"error"
      Step   *apply.Step     `json:"step,omitempty"`
      Text   string          `json:"text,omitempty"`
      Result *apply.Result   `json:"result,omitempty"`
      Error  string          `json:"error,omitempty"`
  }
  type Client struct { Socket, Token string }
  func (c *Client) Apply(ctx context.Context, req apply.Request, emit func(apply.Step)) (apply.Result, error) // implements apply.Runner
  func (c *Client) Call(ctx context.Context, op string, in, out any) error

  func Serve(ctx context.Context, socket, tokenFile string, deps Deps) error
  ```
  Wire format: one JSON object per line over the Unix stream. `Deps` carries `Applier apply.Runner`, `Version string`, `Logger *slog.Logger`.

- [ ] **Step 1: Write failing tests** — `TestClientServerRoundTrip` (temp socket, `config.apply` with `SimulatedEnv`, frames arrive in order, result ok), `TestServerRejectsBadToken`, `TestServerRejectsUnknownOp`, `TestServerAllowsOneApplyAtATime` (second concurrent call gets `busy`), `TestClientReturnsErrorFrame`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** `net.Listen("unix", socket)`, `os.Chmod(socket, 0660)`, peer credentials (`SO_PEERCRED`) checking `uid == 0 || uid == os.Getuid()` (test) and the token from `helper.token`. Ops: `version`, `config.apply`, `service.reload`, `service.restart`, `stats.dump`. Unknown op → error frame `unknown_op`. Only one `config.apply` at a time (`mutex` + `busy`).

- [ ] **Step 4: Verify** — PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/helper && git commit -m "feat: privileged helper over unix socket"
```

---

### Task 12: Jobs manager with persisted logs and SSE fan-out

**Files:**
- Create: `internal/jobs/manager.go`, `internal/jobs/stream.go`
- Test: `internal/jobs/jobs_test.go`

**Interfaces:**
- Consumes: `*sql.DB`.
- Produces:
  ```go
  type Job struct { ID string; Type, Status string; ActorID int64; ParamsJSON, ResultJSON []byte; Error string; CreatedAt time.Time; StartedAt, FinishedAt *time.Time }
  type Line struct { Seq int64; Stream, Text string; TS time.Time }
  type Manager struct { DB *sql.DB; Now func() time.Time }
  func (m *Manager) Create(ctx context.Context, typ string, actorID int64, params any) (Job, error)
  func (m *Manager) Start(ctx context.Context, id string) error
  func (m *Manager) Log(ctx context.Context, id, stream, text string) error
  func (m *Manager) Finish(ctx context.Context, id, status string, result any, errMsg string) error
  func (m *Manager) Get(ctx context.Context, id string) (Job, error)
  func (m *Manager) Lines(ctx context.Context, id string, after int64) ([]Line, error)
  func (m *Manager) Subscribe(id string) (<-chan Line, func())
  func (m *Manager) ActiveApply(ctx context.Context) (bool, error) // status in ('queued','running') and type='apply'
  ```

- [ ] **Step 1: Write failing tests** — `TestCreateLogFinishPersists`, `TestSubscribeReceivesLines`, `TestLinesAfterSeq`, `TestActiveApply`, `TestFinishIsIdempotent`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** with an in-memory `map[string]*stream` protected by a mutex; lines are inserted into `job_logs` and fanned out to subscribers. Bounded subscriber buffer (256) with drop-oldest.

- [ ] **Step 4: Verify** — PASS with `-race`.

- [ ] **Step 5: Commit**

```bash
git add internal/jobs && git commit -m "feat: async jobs with persisted logs and subscribers"
```

---

### Task 13: API server, auth routes, and middleware wiring

**Files:**
- Create: `internal/api/server.go`, `internal/api/auth_handlers.go`
- Test: `internal/api/auth_test.go`

**Interfaces:**
- Consumes: Tasks 3, 5, 6, 12; `apply.Runner`.
- Produces:
  ```go
  type Deps struct {
      DB *sql.DB; Sessions *auth.Store; Guard *auth.Guard
      Jobs *jobs.Manager; Applier apply.Runner; CSRFSecret []byte
      Dev bool; Version string; Now func() time.Time
  }
  type Server struct { Deps }
  func New(d Deps) *Server
  func (s *Server) Routes() http.Handler
  ```
  Routes: `GET /api/health`, `POST /api/login` → `{user, csrf_token}`, `POST /api/logout`, `GET /api/session` → `{user, csrf_token}`, `POST /api/account/password`, plus the M1 config routes registered in Task 14.

- [ ] **Step 1: Write failing tests** — `TestLoginSetsCookieAndReturnsCSRF`, `TestLoginWrongPasswordLockedAfterFive`, `TestSessionRequiresCookie`, `TestCSRFRequiredOnMutation`, `TestLogoutRevokes`, `TestPasswordChangeRevokesOtherSessions`, `TestCookieFlags` (HttpOnly, SameSite=Strict; Secure when `Dev=false`).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** the router with Go 1.22 method patterns; auth middleware that loads the session, puts it in context, and returns 401 problem JSON; CSRF middleware for non-GET methods comparing `X-CSRF-Token` with `CSRFToken(session.Token, secret)`. Login checks `Guard.Locked`, verifies with `auth.Verify` (bcrypt/APR1 included), records the attempt, and on success rehashes to Argon2id when `NeedsRehash` (update `password_hash` only — do not bump `pw_version`, or the login upgrade would revoke its own session), then sets the cookie and returns the CSRF token. Seed a dev-only `admin` user when `Dev` and the users table is empty (password `admin`, printed warning).

- [ ] **Step 4: Verify** — PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/api && git commit -m "feat: api server, session auth and csrf middleware"
```

---

### Task 14: Config and Lamanlabuh API (status, diff, apply, versions, discard)

**Files:**
- Create: `internal/api/config_handlers.go`, `internal/api/lamanlabuh_handlers.go`, `internal/audit/audit.go`
- Modify: `internal/api/server.go` (register the new routes)
- Test: `internal/api/config_test.go`, `internal/audit/audit_test.go`

**Interfaces:**
- Consumes: `configstate`, `render`, `diff`, `jobs`, `apply.Runner`.
- Produces endpoints:
  ```
  GET  /api/overview
  GET  /api/config/status
  GET  /api/config/diff
  POST /api/config/apply          {restart_confirmed:bool} → {job_id}
  POST /api/config/discard
  GET  /api/config/versions
  POST /api/config/versions/{id}/apply → {job_id}
  GET  /api/lamanlabuh
  PUT  /api/lamanlabuh            header X-Draft-Revision
  GET  /api/jobs/{id}
  GET  /api/jobs/{id}/stream      (SSE)
  GET  /api/audit?limit=
  ```
  `PUT` bodies: `{"ips":[{"ip":"1.2.3.4","enabled":true}]}`. Validation: `net.ParseIP`, max 6 enabled per family, unique IPs.

- [ ] **Step 1: Write failing tests** — `TestConfigStatusCountsPending`, `TestLamanlabuhPutBumpsRevision`, `TestLamanlabuhPutStaleRevision409`, `TestApplyRestartConfirmationRequired422`, `TestApplyRefusesUnmanaged409`, `TestApplyCreatesJobAndStreamsSteps`, `TestAuditWrittenOnApply`, `TestDiscardRestoresAppliedState`, `TestVersionApplyRestoresLogicalState`, `TestDiffShowsAddedLine`, `TestJobsSSE` (httptest + scanner reads 2 events).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement**

  - Status: draft/applied revisions, `pending = draft != applied`, changed file count from `diff.Between(appliedFiles, renderedDraft)`, `activation` from `render.Classify`.
  - Apply: reject when `jobs.ActiveApply`; load the latest applied revision's
    `state_json` as `PreviousState` (zero `State` when none); create job;
    goroutine calls `Applier.Apply` and emits every `Step` to `Jobs.Log`; on
    success write `config_revisions` (state+files+sha), `SetApplied`, and an
    audit row via `audit.Write` (`actor`, `ip`, `action="config.apply"`,
    `summary`, `job_id`, `result`).
  - Audit package: `type Entry struct { ID, ActorID int64; IP, Action, Entity, Summary, Result string; TS time.Time }`, `func Write(ctx context.Context, db *sql.DB, e Entry) error`, `func List(ctx context.Context, db *sql.DB, limit int) ([]Entry, error)`.
  - `GET /api/audit` returns the last 100 entries ordered newest first.
  - Discard: load the latest applied revision's `state_json`, `Restore`, `BumpDraft`.
  - Version apply: `Restore(rev.StateJSON)`, `BumpDraft`, then the same job path (documented: the draft reflects the restored state even if apply fails).
  - SSE: `text/event-stream`, `id:` = seq, replay `after`/`Last-Event-ID`, then subscribe; heartbeat `: ping` every 15 s; stop on request context done.

- [ ] **Step 4: Verify** — PASS with `-race`.

- [ ] **Step 5: Commit**

```bash
git add internal/api && git commit -m "feat: config lifecycle and lamanlabuh api"
```

---

### Task 15: Frontend scaffold, tokens, and login

**Files:**
- Create: `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json`, `web/index.html`
- Create: `web/src/main.tsx`, `web/src/router.tsx`, `web/src/styles/tokens.css`, `web/src/styles/index.css`
- Create: `web/src/lib/api.ts`, `web/src/lib/api.test.ts`
- Create: `web/src/routes/login.tsx`, `web/src/components/ui/{button,input,card,label,spinner}.tsx`
- Modify: `internal/webui/dist/` build output

**Interfaces:**
- Consumes: M1 API.
- Produces:
  ```ts
  // lib/api.ts
  export class ApiError extends Error { status: number; code?: string }
  export async function api<T>(path: string, init?: RequestInit & { draftRevision?: number }): Promise<T>
  export function setCSRFToken(token: string | null): void
  ```
  Vite build `outDir: "../internal/webui/dist"`, `emptyOutDir: true`; dev proxy `/api` → `http://127.0.0.1:8090`.

- [ ] **Step 1: Scaffold and install**

```bash
cd /root/opencode/yasuradns/web
npm init -y
npm i react@19 react-dom@19 @tanstack/react-router @tanstack/react-query zod react-hook-form lucide-react sonner cmdk uplot
npm i -D typescript vite @vitejs/plugin-react tailwindcss @tailwindcss/vite vitest jsdom @testing-library/react @testing-library/jest-dom @types/react @types/react-dom
```

Add `@fontsource-variable/inter`, `@fontsource-variable/space-grotesk`, `@fontsource-variable/jetbrains-mono`.

- [ ] **Step 2: Write the failing api test**

```ts
it("sends the csrf header and draft revision", async () => {
  setCSRFToken("tok");
  await api("/api/lamanlabuh", { method: "PUT", body: JSON.stringify({ ips: [] }), draftRevision: 7 });
  const [url, init] = (fetch as any).mock.calls[0];
  expect(init.headers["X-CSRF-Token"]).toBe("tok");
  expect(init.headers["X-Draft-Revision"]).toBe("7");
});
it("maps problem json to ApiError", async () => { /* 409 body → ApiError.status/code */ });
```

- [ ] **Step 3: Run to fail** — `npm test` → FAIL.

- [ ] **Step 4: Implement** tokens (`--primary:#006D36`, full M2C palette from the design doc), Tailwind v4 `@import "tailwindcss"` + `@theme` variables, base typography (Inter/Space Grotesk/JetBrains Mono), the UI primitives, the API client (credentials include, CSRF header injection, problem parsing), router with `/login` and `/` (redirect to login when 401), and the login screen (two-panel desktop, stacked mobile, error/lockout states in Indonesian). Exact labels used by the E2E: field **"Nama pengguna"**, field **"Kata sandi"**, button **"Masuk"**; errors **"Nama pengguna atau kata sandi salah"** and **"Terlalu banyak percobaan. Coba lagi dalam 15 menit."** Login stores the CSRF token in memory and routes to `/`.

- [ ] **Step 5: Build and verify**

```bash
cd web && npm run build && npm test
cd .. && go test ./internal/webui
```

- [ ] **Step 6: Commit**

```bash
git add web internal/webui/dist && git commit -m "feat: react scaffold, design tokens and login"
```

---

### Task 16: App shell, navigation, dashboard, account

**Files:**
- Create: `web/src/routes/__root.tsx`, `web/src/routes/index.tsx`, `web/src/routes/account.tsx`
- Create: `web/src/components/shell/{Sidebar,Topbar,ThemeToggle,UserMenu}.tsx`
- Create: `web/src/components/ui/{badge,dialog,table,switch}.tsx`
- Create: `web/src/lib/queries.ts`, `web/src/lib/sse.ts`
- Test: `web/src/lib/sse.test.ts`

**Interfaces:**
- Consumes: `api`, `GET /api/overview`, `GET /api/session`.
- Produces: the shell every later screen uses: sidebar groups (Ringkasan, Proteksi, Jaringan, Monitor, Sistem); M1 shows only implemented entries and marks future-milestone entries as "belum tersedia" until their milestone adds them (never labels them "fase 2"); topbar with resolver pill, pending tray slot, command palette trigger, theme toggle, user menu; mobile drawer + bottom nav; dashboard cards (Unbound state, version, QPS, blocked count, blocklist count, resource placeholders); account screen (password change, sessions list).

- [ ] **Step 1: Write the failing SSE/cache test** — `TestSSEParsesEvents` (feed frames, assert `onmessage`/`onerror` callbacks), `TestQueryInvalidationOnApplyEvent`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** the shell and dashboard. Theme: `light|dark|system` in `localStorage`, applied on `<html class="dark">`, `prefers-color-scheme` listener for system. Dashboard uses TanStack Query with 15 s refetch; SSE hook is available but only used by job logs in M1. Mobile: drawer at `<821px`, bottom nav with Dashboard/Stats/Inspector/Sistem (disabled until built).

- [ ] **Step 4: Verify** — `npm test && npm run build`.

- [ ] **Step 5: Commit**

```bash
git add web && git commit -m "feat: app shell, navigation, dashboard and account"
```

---

### Task 17: Lamanlabuh screen, pending tray, apply dialog, versions

**Files:**
- Create: `web/src/routes/lamanlabuh.tsx`, `web/src/routes/config-history.tsx`
- Create: `web/src/components/shell/PendingTray.tsx`
- Create: `web/src/components/config/{ApplyDialog,DiffView,VersionList}.tsx`
- Create: `web/src/components/jobs/JobLogDialog.tsx`
- Test: `web/src/components/config/diff.test.ts`

**Interfaces:**
- Consumes: Task 14 endpoints; `X-Draft-Revision`.
- Produces: the vertical slice — edit sinkhole IPs → draft bumps → tray shows count → diff → apply (with restart warning when classification is `restart`) → live job log → applied state → version list → rollback.

- [ ] **Step 1: Write the failing diff-render test** — `TestDiffViewMarksAddRemove` (unified patch → `+`/`-`/context classes and line numbers).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement**

  - Lamanlabuh route `/lamanlabuh`: table of IPv4/IPv6 rows, add/remove/toggle, inline `isIP` validation, max-6 rule, save with `X-Draft-Revision`; on 409 show "data berubah, muat ulang" with a reload action. Required labels/ids for the E2E: button **"Tambah IP"**, field **"Alamat IP"**, button **"Simpan"**.
  - PendingTray: polls `GET /api/config/status` (or invalidates from mutations), shows `data-testid="pending-count"` with "N perubahan · butuh restart/reload", links to diff/apply/discard.
  - DiffView: server-provided unified diff with added/removed line styling; button **"Lihat diff"**.
  - ApplyDialog: lists affected files and activation; if `restart`, shows the warning and a required checkbox ("Saya siap DNS terputus 2–5 detik"); button **"Terapkan"** opens JobLogDialog with SSE; on success invalidates status/versions and toasts.
  - JobLogDialog: `EventSource` (or fetch stream), mono lines, auto-scroll, close on finish; `data-testid="job-status"` shows "Berhasil" / "Gagal (dikembalikan)".
  - VersionList on route `/config/history`: heading link **"Riwayat konfigurasi"**, rows with `data-testid="version-row"`, actor/time/note; "Terapkan ulang" → confirm → job.
  - Register all three routes in `web/src/router.tsx` and add "Riwayat konfigurasi" to the Lamanlabuh screen's action group (not to the main sidebar).
  - Account lives in Task 16; do not duplicate it here.

- [ ] **Step 4: Verify** — `npm test && npm run build && go build ./...`.

- [ ] **Step 5: Commit**

```bash
git add web && git commit -m "feat: lamanlabuh flow with diff, apply, job log and rollback"
```

---

### Task 18: Dev-mode server wiring and Playwright E2E

**Files:**
- Modify: `cmd/yasuradns/main.go`
- Create: `web/playwright.config.ts`, `web/e2e/m1.spec.ts`
- Test: E2E suite

**Interfaces:**
- Consumes: everything above.
- Produces: `yasuradns serve --dev --root /tmp/yasuradns-dev --listen 127.0.0.1:8090` that creates the DB under root, seeds `admin`/`admin`, uses `SimulatedEnv` + `render.Paths{Root: root}` + `AllowTakeover:true` in-process (no helper socket), and serves the embedded SPA. `npm run e2e` starts it and runs Playwright.

- [ ] **Step 1: Write the failing E2E**

```ts
test("lamanlabuh apply flow", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("admin");
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("link", { name: "Lamanlabuh" }).click();
  await page.getByRole("button", { name: "Tambah IP" }).click();
  await page.getByLabel("Alamat IP").fill("10.10.10.10");
  await page.getByRole("button", { name: "Simpan" }).click();
  await expect(page.getByTestId("pending-count")).toHaveText("1");
  await page.getByRole("button", { name: "Lihat diff" }).click();
  await expect(page.getByText("+local-data: \"blacklist. 60 IN A 10.10.10.10\"")).toBeVisible();
  await page.getByRole("button", { name: "Terapkan" }).click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 15000 });
  await page.getByRole("link", { name: "Riwayat konfigurasi" }).click();
  await expect(page.getByTestId("version-row")).toHaveCount(1);
});
```

Rollback consistency is proven by the Go tests (`TestVersionApplyRestoresLogicalState`, `TestApplyRollbackRestoresBytes`); the E2E covers the operator path.

- [ ] **Step 2: Run to fail** — `npm run e2e` → FAIL (no dev server / selectors missing).

- [ ] **Step 3: Implement** the dev wiring and any missing `data-testid`s. Add `npm run e2e` script (`playwright test`); `webServer` in `web/playwright.config.ts` runs, from the `web/` directory:

  ```
  rm -rf /tmp/yasuradns-e2e && cd .. && make build && ./bin/yasuradns serve --dev --root /tmp/yasuradns-e2e --listen 127.0.0.1:8090
  ```

  with `url: "http://127.0.0.1:8090/login"` and `reuseExistingServer: false`.

- [ ] **Step 4: Verify** — `cd web && npm run e2e` → PASS.

- [ ] **Step 5: Commit**

```bash
git add cmd internal web && git commit -m "test: dev mode and end-to-end lamanlabuh flow"
```

---

### Task 19: Deploy artifacts (systemd, nginx, install.sh, runbook)

**Files:**
- Create: `systemd/yasuradns.service`, `systemd/yasuradns-helper.service`, `nginx/yasuradns.conf`, `install.sh`, `docs/runbook.md`
- Create: `internal/deploy/templates_test.go`
- Modify: `README.md`

**Interfaces:**
- Consumes: binary from `make build`.
- Produces: a Debian 12 install path with `yasuradns` user (group `unbound`), dirs, helper token, systemd units, nginx vhost, and the cutover/rollback procedure from the spec §13.2.

- [ ] **Step 1: Write the units and vhost**

  - `yasuradns.service`: `User=yasuradns`, `Group=unbound`, `ExecStart=/usr/local/sbin/yasuradns serve`, `Restart=always`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/yasuradns`, `Environment=YASURADNS_LISTEN=127.0.0.1:8090`.
  - `yasuradns-helper.service`: root, `ExecStart=/usr/local/sbin/yasuradns helper --socket /run/yasuradns/helper.sock --token-file /run/yasuradns/helper.token`, `Restart=always`, `RuntimeDirectory=yasuradns`.
  - `nginx/yasuradns.conf`: `listen 40443 ssl`, cert `/etc/nginx/ssl/yasuradns.crt`, `location /` → `http://127.0.0.1:8090` with `proxy_http_version 1.1`, `proxy_set_header Connection ""`, `proxy_buffering off`, `proxy_read_timeout 3600s`, `X-Forwarded-*`, security headers; keep the legacy `/munin/` block commented with a note.
  - `install.sh`: idempotent, `set -euo pipefail`, creates user/dirs, token (`openssl rand -hex 32`, 0640 root:unbound), copies binary, installs units, installs the vhost to `sites-available/yasuradns` + optional `:40444` staging block, `nginx -t`, prints URLs and the cert fingerprint. Certificate handling: if `/etc/nginx/ssl/yasuradns.crt` is missing **or has no SAN extension**, back it up and regenerate a self-signed SAN cert (hostname + all local IPs); keep an existing cert that already has SANs. It must not delete `/var/www/manage` and must not enable the cutover vhost by default.

- [ ] **Step 2: Write the failing verification test** — a Go test `internal/deploy/templates_test.go` that locates the repo root via `runtime.Caller`, parses `nginx/yasuradns.conf` for the required directives and `systemd/*.service` for `User=`/`ExecStart=`/`Restart=`, and asserts `install.sh` contains `set -euo pipefail` and never `rm -rf /var/www` (guard against destructive edits).

- [ ] **Step 3: Run to fail** — `go test ./internal/deploy` → FAIL.

- [ ] **Step 4: Implement / fix until it passes.** Also `bash -n install.sh`.

- [ ] **Step 5: Full verification**

```bash
go build ./... && go vet ./... && go test ./...
cd web && npm test && npm run build && npm run e2e
bash -n ../install.sh
```

- [ ] **Step 6: Commit**

```bash
git add systemd nginx install.sh docs README.md internal/deploy && git commit -m "feat: systemd units, nginx vhost and installer"
```

---

## Milestone Roadmap (task-level plans)

The master index is `2026-12-22-yasuradns-v2-master-roadmap.md`. Each milestone has its own task-level plan:

- **M2 — Unbound engine & supervision:** `2026-12-22-yasuradns-m2-unbound-engine-supervision.md` — reproducible patched Unbound 1.26 build (`filter-database` + bloomfilter), installer verification, systemd `Restart=always` supervision, crash evidence/events, health integration.
- **M3 — Protection & blocklist:** `2026-12-22-yasuradns-m3-protection-blocklist.md` — whitelist, manual blacklist (domain + URL), sources, Go CDB builder/reader, validate-before-swap + `.prev` rollback, Trust DB exact lookup + capped keyword search, blocklist update job/UI.
- **M4 — DNS config, TProxy, bloomfilter:** `2026-12-22-yasuradns-m4-dns-tproxy-bloomfilter.md` — client ACL + kernel-verified nftables, forwarders/resolvers/hosts, options (SafeSearch/SafeSearch RPZ/DNSSEC/SNMP/do-ip6/cache/query streaming), full TProxy + routing table 100 persistence, bloomfilter options + zone list, DNS Inspector.
- **M5 — Security & maintenance:** `2026-12-22-yasuradns-m5-security-maintenance.md` — users/roles, optional TOTP 2FA, profile, fail2ban SSH jail, login-lockout list, guarded web/SSH port changes, Maintenance (reload, restart Unbound, update blacklist, repair graph, safe reset, separate reboot).
- **M6 — Monitoring & activity:** `2026-12-22-yasuradns-m6-monitoring.md` — metrics sampler/rollups, reorganised statistics charts/counters, live clients, Permintaan/live requests, Aktivitas timeline, dashboard charts.
- **M7 — Import, migration & cutover:** `2026-12-22-yasuradns-m7-migration-cutover.md` — legacy importer, live config seeding incl. production cache/bloomfilter, `yasuradns migrate` semi-auto + `--yes`, backup/rollback, final installer/cutover/runbook/smoke checklist.

## Self-Review Notes

- **Spec coverage (M1):** §8.1 process/privilege (T1/T11/T19), §8.2 state/versions/drift (T7; drift detection itself is deferred to the first milestone that expands managed files, with runtime drift added in M4), §8.3 apply pipeline (T10/T11/T14), §8.8 auth/roles/audit (T4/T5/T13; full roles enforced in M5, single superuser in M1), §8.9 nginx (T19), §9 schema (T3 full schema), §10 subset (T13/T14), §11.1 shell + §11.2 Lamanlabuh (T16/T17), §11.4 tokens (T15), §12 security (T4–T6/T13/T19), §13.1–13.2 (T19 scaffold; final artifacts in M7).
- **Known deliberate gaps in M1:** no drift banner yet, no users/roles screen yet (M5), no blocklist (M3), no engine build/TProxy/bloomfilter (M2/M4), no metrics charts (M6), no migration (M7). These are planned, not out of scope.
- **Type consistency:** `apply.Request/Runner` are used by Task 11's client, Task 13's Deps, Task 14's handler, and Task 18's dev wiring; `configstate.State` flows renderer → apply → helper payload; `X-Draft-Revision` is the only concurrency header.
