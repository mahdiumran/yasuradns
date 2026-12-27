# YasuraDNS v2 M5 — Security, Users & Maintenance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax; each task ends with passing tests and one commit.

**Goal:** Ship complete account/role/2FA management, fail2ban SSH jail management, login-lockout list, guarded web/SSH port changes, and all Maintenance actions including safe Reset and separate Reboot.

**Architecture:** Helper typed operations own every privileged security/maintenance action and verify effects. SQLite stores users/2FA/lockout/fail2ban whitelist/settings; generated files (`/etc/fail2ban/jail.d/yasuradns.local`, staged nginx/sshd configs) go through validate → backup → apply → verify → rollback. Role middleware enforced server-side. All actions audit.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§8.8, §8.9, §8.13, §8.14, §9–§12, §15)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1 (auth/jobs/audit), M2 (engine status/restart), M3 (update blocklist job), M4 (options/apply integration).

## Scope

M5 owns users/roles/permissions, optional TOTP 2FA, profile screen, login-lockout list actions, fail2ban SSH jail, web/SSH port changes, and Maintenance screen (Reload, Restart Unbound, Update Blacklist, Repair Graph, Reset, Reboot). It does **not** implement monitoring (M6) or migration (M7).

## Review Focus

1. NOC cannot perform superuser-only users/security/import/rollback/reset/reboot/destructive actions; viewer read-only enforced server-side.
2. 2FA cannot be bypassed/replayed; setup secret visible once; recovery codes one-use; enable/disable requires password verify; secrets encrypted at rest.
3. Fail2ban bad config rolls back and service remains healthy; missing package explicit not fake.
4. Port change verifies new listener, old removed, lockout guard/current connection safe, rollback on failure.
5. Reset resets only panel/DNS config defaults; never touches users/network/SSH/admin password; Reboot separate typed confirmation.

---

## File Structure

```
internal/auth/totp.go, recovery.go, totp_test.go
internal/authz/authz.go, authz_test.go              # role middleware/permission map
internal/api/users_handlers.go, account_handlers.go, security_handlers.go, maintenance_handlers.go
internal/fail2ban/config.go, parse.go, tests
internal/helper/ops_fail2ban.go, ops_ports.go, ops_maintenance.go
internal/portchange/plan.go, verify.go, tests
internal/maintenance/reset.go, reset_test.go
web/src/routes/{users,account,security,maintenance}.tsx
web/src/components/security/{Fail2banPanel,LockoutList,PortSettings}.tsx
systemd/fail2ban drop-in template: templates/fail2ban/yasuradns.local.tmpl
```

---

### Task 1: Role/permission middleware and Users management

**Files:**
- Create: `internal/authz/authz.go`, `internal/authz/authz_test.go`, `internal/api/users_handlers.go`, tests
- Modify: `internal/api/server.go` (wire authz), `internal/auth/sessions.go` if role cached
- Create: `web/src/routes/users.tsx`, components, tests

**Interfaces:**
- Consumes: M1 sessions/audit.
- Produces:
  ```go
  type Permission string // e.g. PermUsersManage, PermSecurityManage, PermDNSWrite, PermMaintenanceRoutine, PermMaintenanceDestructive, PermRollbackImport, PermView
  func Require(role string, p Permission) bool
  ```
  Endpoints: `GET/POST/PATCH/DELETE /api/users[/{id}]` (superuser), `POST /api/users/{id}/reset-password`, `DELETE /api/users/{id}/sessions`. User responses include role, 2FA status, disabled, sessions count; never password hash/secret.

- [ ] **Step 1: Write failing tests** — permission matrix superuser/noc/viewer for every permission; NOC allowed DNS ops + reload/restart/update blocklist, denied users/security/import/rollback/reset/reboot; viewer denied all mutations; cannot disable/demote last active superuser; delete/disable revokes sessions; reset password bumps `pw_version`; API hides hashes; audit rows for create/edit/role/disable/reset/session revoke; UI list shows role/2FA/status/sessions.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** authz map + middleware on all routes, user CRUD/reset/session APIs and tidy Users screen. Ensure role changes invalidate active session authorization (session lookup fetches current user role/disabled).

- [ ] **Step 4: Verify** — `go test ./internal/authz ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: role permissions and user management"
```

---

### Task 2: Optional TOTP 2FA, recovery codes, profile account flow

**Files:**
- Create: `internal/auth/totp.go`, `internal/auth/recovery.go`, tests
- Create: `internal/api/account_handlers.go`, tests
- Modify: `internal/auth/sessions.go`/login handlers for two-step login
- Create: `web/src/routes/account.tsx` (upgrade), components, tests

**Interfaces:**
- Consumes: Task 1 user model, M1 password verify.
- Produces:
  ```go
  func GenerateSecret() (secret string, otpauthURI string, qrPNG []byte, err error)
  func VerifyTOTP(secret, code string, now time.Time) bool // ±1 window, replay protection
  func GenerateRecoveryCodes(n int) (plain []string, hashes []string)
  func VerifyRecoveryCode(hash, code string, usedAt *time.Time) bool
  ```
  Endpoints: `POST /api/account/2fa/setup` (returns one-time secret/URI/local QR PNG), `POST /api/account/2fa/verify`, `POST /api/account/2fa/disable` (requires password), `POST /api/account/2fa/recovery-codes` (regenerate with password), `GET /api/account/sessions`, `DELETE /api/account/sessions/{id}`.
  Login: when `totp_enabled`, password success returns `mfa_required` challenge token, then `POST /api/login/2fa` with code/recovery code; session only created after both.

- [ ] **Step 1: Write failing tests** — RFC 6238 vectors; replay same TOTP rejected; window skew accepted; QR generated locally (no external URL request; PNG decode/otpauth URI expected); setup doesn't enable until verify; disable requires password; recovery code single-use & regenerates; secret encrypted at rest and never returned after setup; two-step login doesn't create session before second factor; role/disabled checked at both steps; audit for enable/disable/regenerate/sessions; UI account profile supports QR/recovery codes/session end.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** TOTP/QR (Go library bundled, no CDN), recovery code hashing, encryption key management shared with helper/config, login challenge table/token in M1 schema or forward migration, APIs + Account UI. Tests use fake clock.

- [ ] **Step 4: Verify** — `go test ./internal/auth ./internal/api -race`, `cd web && npm test && npm run build`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: optional TOTP 2FA, recovery codes and profile flow"
```

---

### Task 3: Login-lockout list API and Security list

**Files:**
- Create: `internal/api/security_handlers.go` (lockout part), tests
- Modify: `internal/auth/login_guard.go` (query helpers/unlock)
- Create: `web/src/components/security/LockoutList.tsx`, `web/src/routes/security.tsx`, tests

**Interfaces:**
- Consumes: M1 `login_attempts` (ip, username, ts, ok), guard policy 5 failures/15 min.
- Produces:
  ```go
  type LockoutRow struct { IP string; Failures int; LastAttempt time.Time; LockedUntil time.Time; RemainingSeconds int; Locked bool }
  func (g *Guard) ListLocked(ctx context.Context, now time.Time) ([]LockoutRow, error)
  func (g *Guard) Unlock(ctx context.Context, ip string) error
  ```
  Endpoints: `GET /api/security/lockouts`, `POST /api/security/lockouts/{ip}/unlock`; action add-to-whitelist reuses M5 Task 4 `fail2ban_whitelist`.

- [ ] **Step 1: Write failing tests** — locked rows computed from failures in window incl. failed count/last attempt/remaining; successful login resets/does not lock; unlock clears active failures and audited; add whitelist audited; account disabled appears only in Users not lockout list; viewer/noc forbidden; UI table displays status/remaining and actions.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** guard query/unlock (append audit; either mark attempts reset or insert reset marker consistent with guard semantics), API, UI component. Use same IP normalization (v4/v6) as login guard.

- [ ] **Step 4: Verify** — `go test ./internal/auth ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: login lockout list and audited unlock"
```

---

### Task 4: Fail2ban SSH jail management

**Files:**
- Create: `internal/fail2ban/config.go`, `parse.go`, tests; `internal/helper/ops_fail2ban.go`, tests
- Create: `templates/fail2ban/yasuradns.local.tmpl`
- Create: `internal/api/security_handlers.go` (fail2ban part), tests
- Create: `web/src/components/security/Fail2banPanel.tsx`, tests

**Interfaces:**
- Consumes: `fail2ban_whitelist` table/settings, typed helper.
- Produces helper ops `fail2ban.status` (banned list + jail settings readback), `fail2ban.unban`, `fail2ban.apply_config`; renderer writes deterministic `/etc/fail2ban/jail.d/yasuradns.local` with `[sshd]`/configured jail `enabled`, `bantime`, `findtime`, `maxretry`, `ignoreip` (whitelist + loopback). APIs per spec §10: banned, unban, whitelist CRUD, `GET/PUT /api/security/fail2ban/ssh-jail-settings`.

- [ ] **Step 1: Write failing tests** — template renders all settings/whitelist/loopback; parse `fail2ban-client status sshd` banned IP list robustly incl. empty; validate rejects bad durations/numbers; invalid config (`fail2ban-client -t` fail) preserves previous file/service and returns failure; successful apply reloads config and readback verifies values; unban calls typed `fail2ban-client set sshd unbanip <validated-IP>` and audits; missing fail2ban returns explicit unavailable state (not silent success/failure apply); whitelist CIDR validation; hierarchical UI menu Security → Fail2ban → SSH → Pengaturan with fields; API role superuser only.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** config renderer/parser, typed helper ops (no shell; commands args array), atomic write with backup/rollback, APIs/UI with banned list, unban, whitelist, nested settings; record events/audit.

- [ ] **Step 4: Verify** — `go test ./internal/fail2ban ./internal/helper ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal templates web && git commit -m "feat: fail2ban SSH jail management with validation and rollback"
```

---

### Task 5: Guarded web/SSH port changes

**Files:**
- Create: `internal/portchange/plan.go`, `verify.go`, tests; `internal/helper/ops_ports.go`, tests
- Modify: `internal/api/security_handlers.go` (port part), tests
- Create: `web/src/components/security/PortSettings.tsx`, tests
- Modify: `nginx/yasuradns.conf` template or installer vhost rendering to use configured port

**Interfaces:**
- Consumes: settings `web_port` (default 40443), `ssh_port` (default 22); typed exec.
- Produces:
  ```go
  type PortPlan struct { Service, OldPort, NewPort int; StagedConfig, BackupConfig string; ValidateCmd, ReloadCmd []string }
  func ValidatePortChange(kind string, newPort int, currentListeners []int) error
  ```
  Helper ops `port.validate`, `port.apply_web`, `port.apply_ssh` (or generic typed `port.apply` with validated kind+port). APIs: `GET /api/security/ports`, `PUT /api/security/web-port`, `PUT /api/security/ssh-port` with typed confirmation body; preflight returns lockout warnings (`current connection depends on old port`, source CDR).

- [ ] **Step 1: Write failing tests** — range 1–65535 excludes privileged/reserved? allow >=1024 validation; collide with existing listener/other service rejected; nginx `nginx -t` failure writes nothing; sshd `sshd -t` failure writes nothing; success writes staged+backup, reloads/reloads service, verifies new port listening and old not via fake `ss -ltnp`, verifies lockout guard, keeps session/reconnect copy; failure after reload restores backup+reload+verifies old listener; typed confirmation required; audit/events; changing SSH port warns about current connection/port and requires guard; UI fields/forms show current listeners and force confirmation.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** plan/verify with typed exec (no shell), helper ops with backup/rollback, API/UI. Update nginx vhost/sshd drop-in managed files under `/etc/yasuradns/`; ensure nginx default remains 40443; installer uses setting/default. Guarantee old port cleanup only when owned by yasuradns config.

- [ ] **Step 4: Verify** — `go test ./internal/portchange ./internal/helper ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web nginx && git commit -m "feat: guarded web and SSH port changes with verification and rollback"
```

---

### Task 6: Maintenance actions: reload, restart, update blocklist, repair graph

**Files:**
- Create: `internal/helper/ops_maintenance.go`, tests; `internal/api/maintenance_handlers.go`, tests
- Create: `web/src/routes/maintenance.tsx`, components, tests
- Test: `internal/api/maintenance_test.go`, `internal/helper/ops_maintenance_test.go`

**Interfaces:**
- Consumes: M2 engine check/status/restart, M3 blocklist job.
- Produces endpoints per spec §10: `POST /api/actions/reload`, `/api/actions/restart` (or unified maintenance), `/api/maintenance/update-blocklist`, `/api/maintenance/repair-graph`; helper ops `maintenance.repair_graph` (legacy Munin script via typed command with benign not-installed) and reuse `service.reload`/`service.restart`. Role: reload/restart/update-blocklist allowed for NOC; repair graph superuser (or per authz matrix—document in Task 1).

- [ ] **Step 1: Write failing tests** — reload calls control reload, verify response/failure; restart reports failure + crash evidence if unhealthy; update-blocklist starts existing M3 job and streams logs; repair graph missing script/Munin benign no-op vs present executes typed script and audits; job log/events/audit; viewer blocked; NOC allowed routine actions; UI action cards with consequence dialogs + live JobLogDialog.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** APIs/jobs/UI and typed helper ops. Do not bundle restart into reload. Make failure states explicit.

- [ ] **Step 4: Verify** — `go test ./internal/helper ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: maintenance reload, restart, blocklist and graph repair"
```

---

### Task 7: Safe Reset and separate Reboot

**Files:**
- Create: `internal/maintenance/reset.go`, `reset_test.go`, `internal/helper/ops_maintenance.go` additions
- Modify: `internal/api/maintenance_handlers.go`, `web/src/routes/maintenance.tsx`, tests

**Interfaces:**
- Consumes: M1 revisions/snapshots/audit, apply pipeline, users table, settings.
- Produces:
  - `POST /api/maintenance/reset` body requires typed confirmation phrase (e.g. `RESET`) and role superuser. Reset builds default DNS/panel state (options, protection lists/blocklist local/sources? per spec: panel/DNS config defaults) and runs through normal apply with backup/version; preserves `users`, OS network config, SSH keys/port, admin password, sessions; creates backup tar/revision; audited; previous revision available for rollback.
  - `POST /api/maintenance/reboot` body requires typed phrase; helper schedules/executes reboot only after event/audit; distinct from other actions; UI shows disconnect message.

- [ ] **Step 1: Write failing tests** — reset snapshot/backup created before changes; default managed DNS state applied via pipeline with health; users/password hashes/TOTP/SSH port/network client sets? (explicit list per spec) unchanged assertions; admin password never becomes `admin`/`trust-ng`; failure mid-reset rolls back and keeps prior state; audit/event/job; reboot requires typed phrase and superuser, emits queued event, calls typed reboot command only in final step; NOC denied both; UI consequence copy states preservation.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** reset defaults and preservation explicitly; create backup via typed helper op; run apply pipeline; separate reboot endpoint/helper op (typed `systemctl reboot` or chosen command). Avoid shell strings; Windows irrelevant.

- [ ] **Step 4: Verify** — `go test ./internal/maintenance ./internal/helper ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: safe reset and separate guarded reboot"
```

---

### Task 8: Security/Maintenance E2E, docs, final verification

**Files:**
- Create: `web/e2e/security-maintenance.spec.ts`
- Modify: `docs/runbook.md`, `README.md`

- [ ] **Step 1: Write E2E** — superuser creates NOC user + role restrictions; 2FA enable/login/recovery/disable; lockout list unlock & whitelist; fail2ban settings + unban/whitelist; web/SSH port form validation/confirmation; NOC allowed routine maintenance but denied reset/reboot/security; reset typed confirmation keeps admin login and users; reboot form separate confirmation (simulated env no real reboot); audit rows appear.

- [ ] **Step 2: Run to fail**, implement missing fixtures/test IDs, then pass.

- [ ] **Step 3: Document** role matrix, 2FA recovery, fail2ban settings/rollback, port-change lockout/rollback, maintenance/reset scope/reboot, helper ops, backups.

- [ ] **Step 4: Verify**

```bash
go build ./... && go vet ./... && go test ./...
cd web && npm test && npm run build && npm run e2e
bash -n install.sh
```

- [ ] **Step 5: Commit**

```bash
git add web docs README.md && git commit -m "test: security and maintenance e2e and runbook"
```

---

## Self-Review

- **Spec coverage:** §8.8 roles/users/2FA/profile/lockout list/audit; §8.9 port flow; §8.13 fail2ban/lockout/ports; §8.14 all maintenance/reset/reboot; §9 tables; §10 endpoints; §11 Keamanan/Maintenance/Users/Akun; §15 tests.
- **Failure modes covered:** role escalation, 2FA bypass/replay/recovery reuse, lockout correctness, fail2ban invalid config rollback/missing package, port lockout/verify/rollback, reset scope/password safety, reboot separate, no shell.
- **Not in M5:** metrics charts (M6), importer/migration (M7).

**Definition of done:** user roles/2FA/profile complete; security screen manages fail2ban, lockouts, guarded ports; maintenance actions all present with confirmations; reset/reboot semantics tested; full suite/e2e pass.
