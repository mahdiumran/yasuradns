# YasuraDNS v2 M2 — Unbound Engine Build & Supervision Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement task-by-task. Steps use checkbox syntax. Every task ends with passing tests and one commit.

**Goal:** Ship a reproducible, verified Unbound 1.26 engine build with both YasuraDNS `filter-database` and `bloomfilter-*` support, supervised by systemd with crash evidence and panel events.

**Architecture:** Upstream Unbound source is pinned by version and SHA-256, patched with `patches/filterdb.patch` and a bloomfilter patch ported from `hdais/unbound-bloomfilter`, then built by `build-unbound.sh`. The installer or an update operation verifies directive support before installing and keeps a previous binary for rollback. A systemd drop-in supervises `unbound.service` with `Restart=always` and bounded restart policy. The helper exposes typed engine checks and records crash/restart evidence (journal, coredump, current revision/job, CDB hashes) as events.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§8.12)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1 (helper protocol, events/jobs, deploy templates).

## Scope

M2 covers the engine build, directive support checks, supervision drop-in, crash evidence and binary update/rollback. M3 implements CDB swap/fallback; M4 exposes bloomfilter options/zones and TProxy in the UI. M2 is not allowed to depend on a locked vendor binary.

## Review Focus

1. A binary lacking either `filter-database` or `bloomfilter-*` must be rejected before install/apply.
2. A patch/build failure must not overwrite the running binary or installed unit.
3. Killing Unbound must auto-restart it and emit an event with evidence.
4. A crash loop must use bounded restart policy instead of hiding forever.
5. Reviewing the installed binary must be reproducible and rollback-able.

---

## File Structure

```
build-unbound.sh                         # fetch/build/patch/verify/install (typed args)
patches/filterdb.patch                   # existing YasuraDNS patch (kept)
patches/bloomfilter.patch                # ported hdais/unbound-bloomfilter patch
engine/unbound-version.env               # pinned version + source URL + SHA256
scripts/unbound/verify-engine.sh         # checkconf smoke for both directives
internal/engine/engine.go                # support check, binary metadata
internal/engine/engine_test.go
internal/engine/evidence.go              # crash evidence collection
internal/engine/evidence_test.go
internal/helper/ops_engine.go            # engine.support_check / engine.status / engine.update
systemd/unbound-yasuradns.conf               # drop-in: Restart=always, restart bounds
internal/deploy/templates_test.go        # extend existing deploy template tests
install.sh                               # invoke build/verify/install + drop-in
docs/runbook.md                          # engine update / crash diagnosis
```

---

### Task 1: Pin Unbound source and build metadata

**Files:**
- Create: `engine/unbound-version.env`, `scripts/unbound/verify-engine.sh`
- Test: `internal/deploy/templates_test.go` additions (or `internal/engine/pin_test.go`)

**Interfaces:**
- Consumes: none.
- Produces: `engine/unbound-version.env` keys `UNBOUND_VERSION=1.26.x`, `UNBOUND_URL=...`, `UNBOUND_SHA256=...`, `FILTERDB_PATCH=patches/filterdb.patch`, `BLOOMFILTER_PATCH=patches/bloomfilter.patch`.

- [ ] **Step 1: Write a failing pin test**

```go
func TestEnginePinHasChecksumAndPatches(t *testing.T) {
    // parse engine/unbound-version.env; require non-empty version/url/sha256
    // require both patch files exist and are non-empty
}
```

- [ ] **Step 2: Run to fail** — `go test ./internal/engine ./internal/deploy` → FAIL.

- [ ] **Step 3: Implement**
Create `engine/unbound-version.env` with the pinned upstream tag matching the YasuraDNS baseline (document exact version after inspecting the source target). Create `scripts/unbound/verify-engine.sh` skeleton (`set -euo pipefail`) that takes a directory prefix and runs binary checks later filled in Task 3.

- [ ] **Step 4: Verify** — `bash -n scripts/unbound/verify-engine.sh && go test ./internal/engine ./internal/deploy` → PASS.

- [ ] **Step 5: Commit**

```bash
git add engine patches scripts internal/engine && git commit -m "chore: pin Unbound source and patch inputs"
```

---

### Task 2: Port and verify the bloomfilter patch

**Files:**
- Modify: `patches/bloomfilter.patch`
- Test: `internal/engine/build_script_test.go` (static assertions) and build smoke in Task 3

**Interfaces:**
- Consumes: Task 1 pin.
- Produces: a patch that applies cleanly to the pinned source and adds the four directives `bloomfilter-size`, `bloomfilter-interval`, `bloomfilter-threshold`, `bloomfilter-ratelimit` and manual/runtime zone support expected by M4.

- [ ] **Step 1: Write failing test** asserting both patch files are referenced by `build-unbound.sh` (created Task 3) and that `patches/bloomfilter.patch` contains the four directive names in added lines (`^\+.*bloomfilter-(size|interval|threshold|ratelimit)`).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Produce the patch** by applying upstream source, porting `hdais/unbound-bloomfilter` changes onto the pinned 1.26 tree, generating a unified diff, and verifying `patch -p1 --dry-run` applies cleanly. Do not modify upstream source in place in the repo; only the patch is committed.

- [ ] **Step 4: Verify** — `patch -p1 --dry-run` on a temporary extracted source tree + static test PASS.

- [ ] **Step 5: Commit**

```bash
git add patches/bloomfilter.patch internal/engine && git commit -m "feat: port bloomfilter patch to pinned Unbound"
```

---

### Task 3: Reproducible `build-unbound.sh` and directive smoke

**Files:**
- Create: `build-unbound.sh`
- Modify: `scripts/unbound/verify-engine.sh`
- Test: `internal/engine/build_script_test.go`

**Interfaces:**
- Consumes: pinned source/patches.
- Produces: `build-unbound.sh [--work DIR] [--out DIR] [--install]` that downloads/checks SHA-256, extracts, applies both patches, configures/builds, runs `unbound-checkconf` smoke, produces binaries (`unbound`, `unbound-checkconf`, `unbound-control`), and verifies directives.

- [ ] **Step 1: Write failing shell/static tests** — must contain runnable build commands, checksum verification (`sha256sum -c` or equivalent), both patches, `set -euo pipefail`, never `curl | sh`, and no silent install without verification.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** `build-unbound.sh` with a temp workdir default under `/tmp/unbound-build` if provided, deterministic flags, and a `--install` path that only installs after:
  - `unbound-checkconf` accepts a config containing `filter-database:` and all four `bloomfilter-*` lines,
  - `strings`/behaviour check confirms support (test with real source, not vendor binary),
  - previous binaries are copied to `/usr/local/lib/yasuradns/unbound.prev/` or equivalent before replacement.

  `verify-engine.sh` checks a candidate binary prefix and prints a machine-readable `ok`/failure line.

- [ ] **Step 4: Verify** — `bash -n build-unbound.sh scripts/unbound/verify-engine.sh`, shellcheck if available, `go test ./internal/engine ./internal/deploy`.

- [ ] **Step 5: Commit**

```bash
git add build-unbound.sh scripts internal/engine && git commit -m "feat: reproducible patched Unbound build and verification"
```

---

### Task 4: Engine support check package and helper op

**Files:**
- Create: `internal/engine/engine.go`, `internal/engine/engine_test.go`, `internal/helper/ops_engine.go`
- Modify: `internal/helper/protocol.go`, `internal/helper/server.go`, `internal/config/config.go` if binary paths are configurable

**Interfaces:**
- Consumes: M1 helper frame/server.
- Produces:
  ```go
  type Support struct {
      Version string
      FilterDatabase bool
      Bloomfilter bool
      CheckconfOK bool
      Details []string
  }
  func (c Checker) Check(ctx context.Context) (Support, error)
  ```
  Helper ops: `engine.support_check`, `version`; `Support` returned from `engine.support_check`.

- [ ] **Step 1: Write failing tests** — `TestSupportRequiresBothDirectives` (fake checkconf accepting filterdb only → error/unsupported), `TestSupportChecksVersion`, `TestHelperEngineSupportCheck`, `TestHelperRejectsUnknownEngineOp`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** using typed exec commands (`unbound -V`, `unbound-checkconf` with a temp config fixture; no shell), configurable binary paths (`UnboundBin`, `CheckconfBin`, `ControlBin`). Wire into `Deps`. Never return success if either directive is missing.

- [ ] **Step 4: Verify** — `go test ./internal/engine ./internal/helper -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/engine internal/helper internal/config && git commit -m "feat: verify patched Unbound capabilities through helper"
```

---

### Task 5: Supervision drop-in and boot/apply verification

**Files:**
- Create: `systemd/unbound-yasuradns.conf`
- Modify: `install.sh`, `internal/deploy/templates_test.go`, `internal/engine/engine.go`
- Test: `internal/engine/supervision_test.go`

**Interfaces:**
- Consumes: Task 4 checker.
- Produces: drop-in `/etc/systemd/system/unbound.service.d/10-yasuradns.conf` with `[Service] Restart=always`, `RestartSec=...`, bounded `StartLimitIntervalSec`/`StartLimitBurst`; helper check `Supervised` verifies unit enabled/active/restart policy via typed systemctl/show.

- [ ] **Step 1: Write failing tests** — template test requires `Restart=always`, a `RestartSec`, start-limit bounds, and correct drop-in path; supervision checker test with fake `systemctl show` output returns supervised true/false.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** drop-in and `install.sh` install path; helper method `engine.CheckSupervision` reads unit properties via `/usr/bin/systemctl show -p ...` typed exec, marks config drift/health warning if missing. Do not rely on `sudo` or shell strings.

- [ ] **Step 4: Verify** — `go test ./internal/engine ./internal/deploy`, `bash -n install.sh`.

- [ ] **Step 5: Commit**

```bash
git add systemd install.sh internal/engine internal/deploy && git commit -m "feat: supervise Unbound with bounded automatic restart"
```

---

### Task 6: Crash evidence collection and events

**Files:**
- Create: `internal/engine/evidence.go`, `internal/engine/evidence_test.go`
- Modify: `internal/helper/ops_engine.go`, `internal/events` or M1 events API usage
- Create/Modify: helper op `engine.status`/`engine.record_crash`

**Interfaces:**
- Consumes: M1 jobs/events DB.
- Produces:
  ```go
  type CrashEvidence struct {
      At time.Time
      ServiceState string
      JournalTail []string
      CoredumpAvailable bool
      RevisionID int64
      ActiveJobID string
      CDBHash string
      CDBPrevHash string
      InSwap bool
  }
  func Collect(ctx context.Context, src EvidenceSource) (CrashEvidence, error)
  func WriteEvent(ctx context.Context, db *sql.DB, ev CrashEvidence) error
  ```

- [ ] **Step 1: Write failing tests** — `TestCollectIncludesJournalTailAndHashes`, `TestCollectMarksCDBSwapInProgress`, `TestEventWrittenOnCrashEvidence`, `TestEvidenceSurvivesEmptyJournal` (bounded/empty safe).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** typed exec of `journalctl -u unbound -n 50 --no-pager` (bounded timeout/output), coredump check, read revision/job state from DB, sha256 of CDB files. Cap stored evidence size; never block helper indefinitely. Event severity `critical`/`warning`, title clearly says Unbound crash/restart.

- [ ] **Step 4: Verify** — `go test ./internal/engine ./internal/helper -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/engine internal/helper && git commit -m "feat: record Unbound crash evidence and events"
```

---

### Task 7: Supervision health integration in apply/reload/restart

**Files:**
- Modify: `internal/apply/apply.go`, `internal/helper/ops.go`, `internal/apply/apply_test.go`
- Test: `internal/apply/supervision_test.go`

**Interfaces:**
- Consumes: Task 4/5/6.
- Produces: after Unbound activation, health step checks process active and supervised; restart failure emits evidence and triggers existing rollback. Helper `service.restart`/`service.reload` return failure when process exits/unhealthy.

- [ ] **Step 1: Write failing tests** — restart command returns success but process is inactive → apply fails and rolls back; kill/restart event recorded; `TestApplyRejectsUnsupportedEngine` when `engine.support_check` fails before writing files.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** guard in apply at preflight: call engine support check if configured; supervise verification after restart; on failure collect evidence and return error; ensure no false success.

- [ ] **Step 4: Verify** — `go test ./internal/apply ./internal/helper -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/apply internal/helper && git commit -m "feat: fail apply on unsupported or unsupervised Unbound"
```

---

### Task 8: Engine binary update with previous-binary rollback

**Files:**
- Create: `internal/engine/update.go`, `internal/engine/update_test.go`
- Modify: `internal/helper/ops_engine.go` (add `engine.update` typed op), `build-unbound.sh` (`--install`)
- Test: `internal/helper/ops_engine_test.go`

**Interfaces:**
- Consumes: Task 3/4.
- Produces:
  ```go
  type UpdateRequest struct { CandidateDir string }
  type UpdateResult struct { InstalledVersion, PreviousVersion string; RolledBack bool }
  func (u *Updater) Update(ctx context.Context, req UpdateRequest, emit func(string)) (UpdateResult, error)
  ```

- [ ] **Step 1: Write failing tests** — candidate missing directives rejected before replacing binaries; checkconf failure restores previous binaries; success saves previous copies; audit/event recorded; no shell.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** validate candidate with Task 4 checker, stop/restart only through systemctl typed exec, copy atomically with fsync, keep previous binary directory, restore and restart on failure, emit job steps/events.

- [ ] **Step 4: Verify** — `go test ./internal/engine ./internal/helper -race`, `bash -n build-unbound.sh`.

- [ ] **Step 5: Commit**

```bash
git add internal/engine internal/helper build-unbound.sh && git commit -m "feat: verified Unbound binary updates with rollback"
```

---

### Task 9: Documentation and final verification

**Files:**
- Modify: `docs/runbook.md`, `README.md`, `install.sh`
- Test: full suite

- [ ] **Step 1: Document** build prerequisites, pinned checksum update process, verifying both directives, install/upgrade/rollback, where crash evidence is stored/shown, restart policy limits, and the locked-vendor-binary prohibition.

- [ ] **Step 2: Verify**

```bash
bash -n build-unbound.sh scripts/unbound/verify-engine.sh install.sh
shellcheck -x build-unbound.sh scripts/unbound/verify-engine.sh install.sh || true
go build ./... && go vet ./... && go test ./...
```

- [ ] **Step 3: Check smoke list** — run `scripts/unbound/verify-engine.sh` against the actual built binary; confirm a kill of Unbound auto-restarts and records evidence on the test box/root.

- [ ] **Step 4: Commit**

```bash
git add docs README.md install.sh && git commit -m "docs: Unbound engine build and supervision runbook"
```

---

## Self-Review

- **Spec coverage:** §8.12 build with both patches, directive verification, `Restart=always` supervision, crash evidence/events, post-restart health; §6 locked-binary constraint; §13 install/update artifacts; §15 engine tests.
- **Failure modes covered:** missing directive, failed build/checkconf, unsupervised unit, crash loop, crash evidence, binary rollback, no shell.
- **Not in M2:** CDB swap safety (M3), bloomfilter UI/zones (M4), TProxy (M4), migration (M7).

**Definition of done:** patched engine builds reproducibly and verifies both directives; helper rejects unsupported binaries; systemd supervision and crash evidence are tested; apply/restart cannot report success with inactive Unbound; binary update rolls back.
