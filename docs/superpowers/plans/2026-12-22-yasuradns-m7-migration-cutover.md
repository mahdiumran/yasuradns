# YasuraDNS v2 M7 — Legacy Import, Migration & Cutover Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax (`- [ ]`). Every task ends with passing tests and one commit.

**Goal:** Finish the initial release with a safe one-time importer from the legacy panel, live Unbound config seeding (production baseline incl. bloomfilter when supported), `yasuradns migrate` semi-automatic + `--yes` workflows with backup/rollback, import UI wizard, finalized installer/nginx/systemd artifacts, runbook, and the on-box smoke checklist.

**Architecture:** Read-only importer scans `/var/www/manage` and `/var/lib/trustng-auth/auth.db` (with `.htpasswd` fallback) into an `import_reports` row plus a draft revision; modeled directives are generated from imported state while unmodeled `unbound.conf` content is preserved verbatim in `panel-custom.conf` with duplicate stripping and a report. `yasuradns migrate` orchestrates scan → report → confirm → backup tarball → import → optional apply, and `--yes` runs unattended with the same backup/rollback guarantees. Legacy files are never modified or deleted; cutover is an nginx vhost switch with a documented rollback.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§2 legacy facts, §8.7, §9, §10, §11 Impor, §12, §13, §14, §15, §16, §17)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1–M6. Legacy `/root/opencode/manage` is **reference only**; copy fixtures into this repo, never edit the reference tree.

## Scope

M7 owns the importer scanner + mapping, live `unbound.conf` seeding, `yasuradns migrate` CLI (semi-auto + `--yes`), backup/restore operations, import APIs/UI wizard, final installer/cutover artifacts, runbook/README, and the final on-box smoke verification. It does not re-implement M1–M6 features; it references and wires them.

## Review Focus

1. Importer is strictly read-only on legacy paths, produces a per-file report with skipped/invalid reasons, and is idempotent.
2. Modeled directives are stripped from the custom snippet to prevent duplicate `unbound.conf` options that would fail `unbound-checkconf`.
3. `--yes` still makes a backup first and can roll back; failure exits non-zero with a report.
4. Cutover never deletes `/var/www/manage`, legacy auth DB, or `/etc/unbound` snapshot; rollback restores the original vhost/timers/PHP-FPM.
5. Unsupported bloomfilter (unpatched binary) is rejected/downgraded with explicit report, never silently rendered.
6. First-run admin password is authoritative; legacy passwords are not blindly trusted for the new panel; lockout history and legacy metrics are not imported.

---

## File Structure

```
internal/import/scan.go              # read-only legacy scanner + report types
internal/import/map.go               # legacy→new mapping, conflict detection
internal/import/unboundconf.go       # live config seeding, custom snippet, duplicate stripping
internal/import/users.go             # auth.db + .htpasswd fallback, role mapping
internal/import/apply.go             # produce draft State from ImportReport
internal/import/*_test.go
internal/import/testdata/...         # copied fixtures (NOT references)
internal/migrate/migrate.go          # orchestration: scan/report/confirm/backup/import/apply
internal/migrate/migrate_test.go
internal/backup/backup.go            # create/verify/restore tarballs
internal/backup/backup_test.go
internal/helper/ops_import.go        # import.scan/import.apply/backup.create/backup.restore
internal/helper/ops_import_test.go
cmd/yasuradns/migrate.go                 # `yasuradns migrate [--yes] [--apply] [--report json]`
cmd/yasuradns/migrate_test.go
internal/api/import_handlers.go      # /api/import/scan, /apply, /migrate
internal/api/import_handlers_test.go
web/src/routes/import.tsx            # wizard UI
web/src/components/import/{ScanReport,ConflictReview,CustomSnippet,MigrationStatus}.tsx
web/e2e/import.spec.ts
deploy/nginx/yasuradns.conf              # default 40443, SSE buffering off, /munin/ block
deploy/nginx/cutover-40444.conf      # temporary cutover vhost
deploy/install.sh                    # final idempotent installer (replaces/extends M1 template)
deploy/uninstall-rollback.md         # cutover rollback steps (documentation cross-ref)
docs/runbook.md
README.md
scripts/smoke/onbox.sh                # on-box smoke checklist driver (non-destructive checks)
```

---

### Task 1: Copy legacy fixtures and write the read-only scanner

**Files:**
- Create: `internal/import/testdata/{manage,etc}/...` (copied fixtures from `/root/opencode/manage` and production-like `/root/opencode/backup-unbound/unbound.conf`; sanitize secrets)
- Create: `internal/import/scan.go`, `internal/import/scan_test.go`

**Interfaces:**
- Consumes: filesystem root paths (injectable `LegacyRoot`, `AuthDB`, `UnboundConf` in tests).
- Produces:
  ```go
  type ScanReport struct {
      Version int
      Files []FileReport        // path, kind, status(imported|partial|skipped|invalid), counts, warnings, errors
      Conflicts []Conflict
      Unmodeled []string        // unmodeled unbound directives preserved in snippet
      Detected bool             // legacy install present
  }
  type FileReport struct { Path, Kind, Status string; Count int; Skipped []LineIssue; Message string }
  type Conflict struct { Kind, Value, Reason string }
  func Scan(ctx context.Context, opts ScanOptions) (ScanReport, error)
  ```
  Scans (if present): legacy whitelist/blacklist domain+URL files, hosts, forwarders, resolvers, lamanlabuh, client sets/CIDR files, options (`ssl.port`, `ssh.port`, SafeSearch, DNSSEC, SNMP, do-ip6, TProxy), blocklist sources, dig/inspector favorites, fail2ban/Munin/maintenance settings, users from auth DB primary and `.htpasswd` fallback. Never writes.

- [ ] **Step 1: Write failing tests** — fixture scan detects every legacy file with correct counts; malformed line reported with line number and reason; missing legacy root → `Detected=false`, no error; symlinks/permission-denied files reported safely; scanner opens legacy paths read-only (test asserts no modify times changed / opened with `O_RDONLY` via injectable FS); auth DB vs `.htpasswd` preference and stale-fallback reporting; no secrets in report output.
- [ ] **Step 2: Run to fail** — `go test ./internal/import` → FAIL.
- [ ] **Step 3: Implement** read-only scanner with injectable FS/clock, safe path handling (no traversal outside legacy root except explicit allowlist), bounded file sizes. Copy fixtures with neutered secrets.
- [ ] **Step 4: Verify** — `go test ./internal/import -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/import && git commit -m "feat: read-only legacy scanner with per-file report"
```

---

### Task 2: Legacy→new mapping and conflict detection

**Files:**
- Create: `internal/import/map.go`, `internal/import/map_test.go`
- Create: `internal/import/users.go`, `internal/import/users_test.go`

**Interfaces:**
- Consumes: Task 1 report.
- Produces:
  ```go
  type MappedState struct { /* protection, clients, lamanlabuh, forwarders, resolvers, hosts, options, sources, roles/users, favorites, ... */ Conflicts []Conflict }
  func Map(report ScanReport, opts MapOptions) (MappedState, error)
  func MapLegacyOptions(legacy LegacyOptions) (NewSettings, []Conflict, error)
  func MapUsers(authRows []LegacyUser, htpasswdRows []HtpasswdUser, roleMap RolePolicy) ([]UserSeed, []Conflict)
  ```
  Mapping rules: legacy option names (`ssl.port`, `ssh.port`, etc.) map to `web_port`/`ssh_port`/`tproxy_enabled`/etc.; build whitelist/blacklist/clients/forwarder/resolver/hosts/lamanlabuh/sources/favorites; map legacy user roles to `superuser|noc|viewer` with role policy review; first-run admin password is set by wizard, not legacy password (legacy hashes imported only where explicitly chosen per policy — default: usernames/roles imported with `must_reset=1` and credentials not trusted, documented). Lockout history and legacy metrics are not imported. Duplicate/conflicting entries across lists are reported as conflicts.

- [ ] **Step 1: Write failing tests** — every mapped field from fixtures; legacy `ssl.port`→`web_port`, `ssh.port`→`ssh_port`; TProxy/bloomfilter flags detected → settings; role mapping matrix including unknown legacy role → conflict; duplicate whitelist/blacklist domain produces conflict not silent dedupe; invalid legacy CIDR/domain/upstream reported not imported; users not trusted without explicit reset flag; lockout/metrics ignored (asserted).
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** mapping with per-item provenance, conflict list, no hidden loss (anything unmapped goes to report). Document role policy and credential policy clearly.
- [ ] **Step 4: Verify** — `go test ./internal/import -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/import && git commit -m "feat: map legacy config, options and users with conflict reporting"
```

---

### Task 3: Live Unbound config seeding, custom snippet and duplicate stripping

**Files:**
- Create: `internal/import/unboundconf.go`, `internal/import/unboundconf_test.go`
- Fixtures: `internal/import/testdata/unbound/production.conf`, `legacy.conf`

**Interfaces:**
- Consumes: live `/etc/unbound/unbound.conf` + includes (read-only), engine support check from M2.
- Produces:
  ```go
  type SeedResult struct {
      Settings NewSettings
      CustomSnippet string    // /etc/unbound/panel-custom.conf
      StrippedModeled []string // directives removed from snippet (report)
      Warnings []string
      BloomfilterSupported bool
  }
  func SeedFromLiveConfig(ctx context.Context, path string, support EngineSupport, mem MemoryInfo) (SeedResult, error)
  ```
  Production baseline defaults when fresh install (no live config): cookie-secret, cache profile (msg 256m, rrset 640m, key 256m, neg 120m, infra 400000), `interface-automatic: yes`, `ip-transparent: yes`, `udp-connect: no`, access-control baseline, auth-zones (`.`, `arpa`, `in-addr.arpa`, `ip6.arpa`), logfile/pidfile/port avoids/threads/trust-anchor, bloomfilter-* only if the patched binary reports support (else omit + report/warning). When importing live config: read values into settings and preserve unmodeled directives verbatim in `panel-custom.conf`; strip modeled directives from the snippet so generated `unbound.conf` doesn't duplicate them. Fresh-install memory check: compute cache + 2×bloomfilter-size estimate and warn/fail per threshold (explicit `--force` escape documented).

- [ ] **Step 1: Write failing tests** — production fixture seeds all cache/flags/auth-zones/bloomfilter into settings; legacy fixture unmodeled directives preserved verbatim; modeled directives removed from snippet and listed in report; duplicate `forward-zone`/`local-zone` in snippet vs generated? (conflict handling documented); bloomfilter options dropped+warned when engine lacks support; memory estimate warning/failure threshold; fresh default template doesn't include locked binary references; `unbound-checkconf` fake validates generated config (no duplicate errors).
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** conf parser (block-aware, includes followed read-only up to bounded depth for seeding; writes only to new yasuradns files), baseline template constants, snippet generator, memory estimator. Add golden tests for generated `unbound.conf`/snippet pair.
- [ ] **Step 4: Verify** — `go test ./internal/import -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/import && git commit -m "feat: seed live Unbound config and preserve unmodeled directives"
```

---

### Task 4: Import apply → draft state and helper ops

**Files:**
- Create: `internal/import/apply.go`, `internal/import/apply_test.go`
- Create: `internal/helper/ops_import.go`, `internal/helper/ops_import_test.go`
- Modify: `internal/helper/protocol.go`, `internal/helper/server.go`

**Interfaces:**
- Consumes: Tasks 2/3, M1 configstate/draft revision.
- Produces:
  ```go
  func ApplyToDraft(ctx context.Context, db *sql.DB, report ScanReport, mapped MappedState, seed SeedResult) (draftRev int64, warnings []string, err error)
  ```
  Helper ops: `import.scan` (runs read-only scan+map+seed, stores `import_reports`), `import.apply` (writes draft state/entities/settings with revision bump; never applies to live services), plus Task 5 backup ops.

- [ ] **Step 1: Write failing tests** — apply populates all entities/settings/sources/users with provenance, bumps draft revision exactly, respects stale revision/409 semantics if client passes expected revision, audit records import, draft does not touch `/etc` or restart services, conflicts/skipped items reported and not imported, idempotent re-scan/apply doesn't duplicate entities (stable keys) unless forced, role superuser only.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** draft writer in transaction, `import_reports` persistence, helper ops with peer/token checks, no shell.
- [ ] **Step 4: Verify** — `go test ./internal/import ./internal/helper -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/import internal/helper && git commit -m "feat: import apply into draft and typed helper import ops"
```

---

### Task 5: Backup create/verify/restore and helper ops

**Files:**
- Create: `internal/backup/backup.go`, `internal/backup/backup_test.go`
- Modify: `internal/helper/ops_import.go` (or `ops_backup.go`), protocol/server
- Test: `internal/helper/ops_backup_test.go`

**Interfaces:**
- Consumes: `/var/www/manage`, legacy auth DB, `/etc/unbound`, yasuradns `/var/lib/yasuradns` files, sqlite DB, nginx vhosts, systemd state.
- Produces:
  ```go
  type Manifest struct { CreatedAt time.Time; Version string; Items []BackupItem; sha256 string }
  func Create(ctx context.Context, opts CreateOptions) (Manifest, string /*path*/, error)
  func Verify(ctx context.Context, archivePath string) error // manifest + checksums
  func Restore(ctx context.Context, archivePath string, opts RestoreOptions) (RestoreResult, error)
  ```
  Helper ops `backup.create`, `backup.restore` (typed, explicit confirm for restore). Backup tarball contains legacy webroot, `/etc/unbound` snapshot, legacy auth DB, yasuradns DB/config, current managed files, and vhost/timer state; written atomically with fsync; never deletes originals.

- [ ] **Step 1: Write failing tests** — create includes all expected items into temp archive; verify detects corruption/missing item; restore into temp root reproduces files byte-for-byte and does not delete newer unrelated files; restore requires typed confirm; backup creation failure aborts migration; checksum/manifest validated; no shell (tar via Go archive/tar).
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** pure-Go tar.gz with manifest/checksums, atomic temp+rename, path safety on extract (no `..`/absolute escapes), helper ops + audit.
- [ ] **Step 4: Verify** — `go test ./internal/backup ./internal/helper -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/backup internal/helper && git commit -m "feat: backup manifest, verification and restore ops"
```

---

### Task 6: `yasuradns migrate` CLI orchestration (semi-auto + `--yes`)

**Files:**
- Create: `internal/migrate/migrate.go`, `internal/migrate/migrate_test.go`
- Create: `cmd/yasuradns/migrate.go`, `cmd/yasuradns/migrate_test.go`

**Interfaces:**
- Consumes: `import.Scan/Map/Seed`, `backup.Create`, `import.ApplyToDraft`, apply pipeline (optional `--apply`), helper client.
- Produces:
  ```go
  type Options struct { Yes, Apply, DryRun bool; ReportPath, BackupDir string; ExpectedRevision *int64 }
  type Result struct { BackupPath string; DraftRevision int64; Applied bool; Report ScanReport; RollbackHint string }
  func Run(ctx context.Context, opts Options, io IO) (Result, error)
  ```
  Flow: scan (read-only) → print human report (files, counts, conflicts, unmodeled snippet, role mapping, warnings) → in non-`--yes` mode show plan and wait for typed confirmation (e.g. `MIGRASI`) → `backup.create` (must succeed) → `import.apply` to draft → optional `--apply` runs apply pipeline with health checks → print next steps/rollback hint. `--yes` skips prompts but never skips backup; any failure exits non-zero leaving legacy untouched and reporting rollback command. `--dry-run` stops after report. Idempotent re-run behavior documented (detect existing import, require explicit flag to overwrite draft).

- [ ] **Step 1: Write failing tests** — semi-auto prompts and aborts cleanly on "no"; `--yes` runs unattended but backup happens first (assert order via fakes); backup failure stops before import; import failure leaves legacy untouched and exits error; `--dry-run` writes nothing; `--apply` invokes pipeline and reports rollback hint on apply failure; JSON report output valid; exit codes (`0` success, non-zero failure/abort documented); idempotence guard.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** CLI with injectable IO/fakes, ordered steps, report rendering, rollback hint referencing backup path. Wire `yasuradns migrate` subcommand flags `--yes --apply --dry-run --report --backup-dir`.
- [ ] **Step 4: Verify** — `go test ./internal/migrate ./cmd/yasuradns -race`.
- [ ] **Step 5: Commit**

```bash
git add internal/migrate cmd && git commit -m "feat: yasuradns migrate CLI with backup, --yes and rollback reporting"
```

---

### Task 7: Import APIs and UI wizard

**Files:**
- Create: `internal/api/import_handlers.go`, `internal/api/import_handlers_test.go`
- Modify: `internal/api/server.go`
- Create: `web/src/routes/import.tsx`, `web/src/components/import/{ScanReport,ConflictReview,CustomSnippet,MigrationStatus}.tsx`
- Modify: router/nav (Impor entry: visible when legacy detected)
- Test: Vitest + `web/e2e/import.spec.ts`

**Interfaces:**
- Consumes: Task 4/5/6.
- Produces endpoints per spec §10:
  - `GET /api/import/scan` (dry-run report; also stores latest report)
  - `POST /api/import/apply` → job creating draft (and marks conflicts accepted per selection)
  - `POST /api/import/migrate` → job running backup→import→optional apply; body `{backup_ack: true, apply: bool, typed_confirmation?: ...}`
  UI wizard: step 1 scan summary/files, step 2 conflicts & role mapping review, step 3 custom snippet review (`panel-custom.conf` preview + stripped directives list), step 4 backup notice + "Buat draft" or "Jalankan migrasi", step 5 job log/status + rollback hint; first-run admin password step is authoritative (separate from imported users). Impor nav shows only when legacy detected or after report exists.

- [ ] **Step 1: Write failing tests** — scan API returns report and never writes; apply requires superuser, creates draft/job, accepts conflict resolutions; migrate requires `backup_ack` and creates backup; role middleware blocks NOC/viewer; UI component tests for report tables, conflict selection, snippet preview stripping list, disabled state when no legacy; e2e first-run scan→review→draft→apply and migrate job (simulated env).
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** API handlers + job orchestration + UI wizard/components with Indonesian copy, empty/error states, test IDs.
- [ ] **Step 4: Verify** — `go test ./internal/api -race`, `cd web && npm test && npm run build`.
- [ ] **Step 5: Commit**

```bash
git add internal/api web && git commit -m "feat: import APIs and migration wizard"
```

---

### Task 8: Finalize deployment artifacts (installer, nginx, systemd, cutover)

**Files:**
- Create/Modify: `deploy/install.sh` (from M1 scaffold, final idempotent installer)
- Create: `deploy/nginx/yasuradns.conf`, `deploy/nginx/cutover-40444.conf`
- Modify: `systemd/*` (yasuradns.service, yasuradns-helper.service, metrics/blocklist timers, unbound drop-in, tproxy routing unit)
- Modify: `internal/deploy/templates_test.go` and add script tests
- Create: `deploy/cutover.md` (or section in runbook)

**Interfaces:**
- Consumes: all prior milestones' artifacts/ops.
- Produces idempotent installer steps: build/install verified patched Unbound via `build-unbound.sh` (M2), create `yasuradns` user/group `unbound`, dirs, helper token, install units/timers, enable nftables service, install fail2ban template (inactive until configured), install nginx vhost templates (default `:40443` respecting current `web_port` setting post-install, `/munin/` block retained, SSE location buffering off), SAN cert upgrade with fingerprint print, temporary `:40444` cutover vhost helper script, `yasuradns migrate` invocation guidance. `--dir` temp-root support for tests; never deletes legacy files.

- [ ] **Step 1: Write failing template/script tests** — nginx template: listen 40443 default (and templated port), TLS cert paths, proxy to 127.0.0.1:8090, `/api/stats/stream` & SSE `proxy_buffering off`, `/munin/` preserved, security headers/CSP, forwarded-header trust loopback; cutover vhost 40444 same cert; installer idempotent (`--dir` temp root run twice passes), enables nftables, installs supervision drop-in, fails when binary lacks directives, does not delete legacy paths (assert preserved), rollback documentation present; `bash -n`/`shellcheck`.
- [ ] **Step 2: Run to fail.**
- [ ] **Step 3: Implement** scripts/templates. Keep dry-run/`--dir` for CI; no `curl | sh`; fail loudly on missing prerequisites.
- [ ] **Step 4: Verify** — `go test ./internal/deploy`, `bash -n deploy/install.sh deploy/*.sh`, `shellcheck -x deploy/*.sh` (if installed).
- [ ] **Step 5: Commit**

```bash
git add deploy systemd internal/deploy && git commit -m "feat: final installer, nginx cutover vhosts and service wiring"
```

---

### Task 9: Runbook, README, on-box smoke checklist and final verification

**Files:**
- Create: `docs/runbook.md`, `README.md`, `scripts/smoke/onbox.sh`
- Modify: spec cross-refs if anything drifted (docs only)

- [ ] **Step 1: Write docs** — architecture overview, prerequisites (Go 1.25, Debian 12, nginx, fail2ban optional), build/test commands, installer + cutover steps (temporary 40444 → vhost switch → remove temp → disable legacy timers + stop php8.2-fpm), `yasuradns migrate` semi-auto/`--yes`/rollback, engine build/verify/update, CDB validate/swap/fallback + retention, TProxy table 100 semantics/ownership, bloomfilter memory/syntax, security port-change/fail2ban/2FA recovery, metrics retention/SSE/streaming, troubleshooting (Unbound crash supervision, nft verification, lockout), rollback matrix (never delete legacy files).
- [ ] **Step 2: Write smoke script** — non-destructive/simulated checks or documented manual checklist covering spec §15: apply safe + rollback, CDB validation/swap/fallback, nftables kernel verification, TProxy redirected query + skip sets + v4/v6 route persistence, bloomfilter restart/health, Unbound kill auto-restart + event, fail2ban unban/whitelist/settings, web/SSH port change verify/rollback, reset scope/admin password preserved, reboot separate confirm, 2FA/roles, stats/SSE/live clients, migration backup/`--yes`/rollback.
- [ ] **Step 3: Run full verification suite**

```bash
go build ./... && go vet ./... && go test ./...
bash -n build-unbound.sh scripts/unbound/verify-engine.sh deploy/install.sh scripts/smoke/onbox.sh
shellcheck -x build-unbound.sh scripts/unbound/verify-engine.sh deploy/*.sh scripts/smoke/onbox.sh || true
cd web && npm test && npm run build && npm run e2e
```

- [ ] **Step 4: Commit**

```bash
git add docs README.md scripts && git commit -m "docs: YasuraDNS v2 runbook, README and on-box smoke checklist"
```

---

## Self-Review

- **Spec coverage:** §8.7 importer + migration script + backup/rollback; §9 import_reports/backup usage; §10 import/migrate endpoints; §11 Impor wizard; §12 security/no legacy deletion; §13 all artifacts + cutover + rollback; §14 initial-release definition; §15 full smoke checklist; §16 open items; §17 decisions.
- **Failure modes covered:** stale `.htpasswd`, duplicate directives/checkconf failure, unsupported bloomfilter, destructive overwrite prevention, legacy modification/deletion prevention, `--yes` backup-first, partial migration rollback, cutover lockout/rollback, memory warnings, idempotence.
- **Coupling:** consumes M1–M6 ops/pipelines; does not reimplement them.

**Definition of done:** importer/scanner/mapper/seeder tested with copied fixtures; `yasuradns migrate` semi-auto and `--yes` safely backup/import/apply with rollback; import API/UI wizard works; installer/nginx/systemd artifacts finalized and idempotent with SSE/no-CDN/CSP checks; runbook/README exist; full build/vet/test/web e2e + script lint pass and on-box smoke checklist is complete/documented.
