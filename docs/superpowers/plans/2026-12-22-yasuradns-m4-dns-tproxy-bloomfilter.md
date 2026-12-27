# YasuraDNS v2 M4 — DNS Configuration, TProxy & Bloomfilter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Check off tasks as you go; each ends with passing tests and one commit.

**Goal:** Complete the DNS configuration surface (clients/nftables, forwarders, resolvers, hosts, options, SafeSearch), make TProxy and bloomfilter real working features, and add the DNS Inspector.

**Architecture:** All DNS config lives in SQLite `State` and renders deterministically to `/etc/unbound/*`, `/etc/tproxy.conf`, `/etc/client_set{,6}`, and `bloomfilter.conf`. The typed helper applies privileged changes and verifies kernel/runtime state (nftables table/sets, TProxy rules and routing table 100, listening control). Startup-only options (bloomfilter, transparency flags, RPZ/cache) require restart confirmation and roll back on failure.

**Spec:** `docs/superpowers/specs/2026-11-26-yasuradns-control-plane-design.md` (§8.2–§8.3, §8.6, §8.10–§8.12, §9–§11, §15)
**Master roadmap:** `docs/superpowers/plans/2026-12-22-yasuradns-v2-master-roadmap.md`
**Depends on:** M1 (pipeline/helper/UI), M2 (patched engine support/supervision), M3 (CDB/trust state).

## Scope

M4 owns client ACL + nftables verification, forwarder/resolver/hosts, options, SafeSearch RPZ, TProxy + persistent IPv4/IPv6 policy routing, bloomfilter options + manual/auto zone list, and DNS Inspector. It does **not** implement users/2FA/fail2ban/ports/maintenance (M5), detailed monitoring (M6), or migration (M7).

## Review Focus

1. nftables apply is only successful after kernel state shows `yasuradns_dns` table/sets with loopback + operator IP allowed; failure is a failed apply.
2. TProxy has a real `/etc/tproxy.conf` equivalent (exact reference skip sets), Unbound transparent flags, and persisted fwmark `0x1` lookup table 100 routes for IPv4 and IPv6; disable cleans up; validate with `nft -c`.
3. Bloomfilter changes are startup-only, warn about 2× `bloomfilter-size` RAM, require restart confirmation, health-check and rollback.
4. SafeSearch is not inert: RPZ is generated/validated; unsupported zone disables toggle instead of lying.
5. No shell; typed helper operations and runtime readback verification.

---

## File Structure

```
internal/configstate/state.go          # add fields for all M4 entities/options
internal/render/{clients,forwarder,resolver,hosts,options,tproxy,bloomfilter,safesearch}.go
internal/render/activation.go          # expand reload/restart classification
internal/helper/ops_nft.go             # nft.apply / nft.verify
internal/helper/ops_tproxy.go          # tproxy.* / routes.*
internal/helper/ops_unbound.go         # lookup / zones list/remove
internal/route/table100.go             # ip/ip6 rule+route planning/parse/verify
internal/api/{clients,dns_handlers,options,tproxy,bloomfilter,inspector}_handlers.go
systemd/yasuradns-tproxy-routing.service
web/src/routes/{clients,forwarder,resolver,hosts,options,inspector}.tsx
web/src/components/dns/{ClientTable,OptionSection,TProxyStatus,BloomfilterZones,InspectorVerdict}.tsx
```

---

### Task 1: Extend config state and renderer for DNS entities/options

**Files:**
- Modify: `internal/configstate/state.go`, tests
- Create: `internal/render/{clients,forwarder,resolver,hosts,options}.go`, tests + golden files
- Modify: `internal/render/paths.go`, `internal/render/render.go`, `internal/render/activation.go`

**Interfaces:**
- Consumes: M1 `State`/`Render`.
- Produces state fields for `Clients []Client`, `ForwarderZones`, `ParentResolvers`, `HostsEntries`, plus settings keys from master roadmap. Render targets:
  `/etc/client_set`, `/etc/client6_set`, `/etc/unbound/forwarder.conf`, `parent.conf`, `hosts.conf`, `unbound.conf`, `module-config.conf`, `rpz.conf`.

- [ ] **Step 1: Write failing tests** — deterministic golden render for v4/v6 client sets (loopback always present, sorted), forwarder multiple upstreams/DoT syntax, resolver parent.conf, hosts local-data, options block (do-ip6, cache sizes, extended-statistics, refuse-any, SafeSearch/DNSSEC, SNMP separate), startup-only classification for cache/bloomfilter/RPZ/transparency/listeners vs reload-safe entity edits.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** paths/renderers and classifiers; static generated header; sort entities; validate IP/CIDR/ports/upstreams before writing. Produce state restore/snapshot coverage for new tables.

- [ ] **Step 4: Verify** — `go test ./internal/configstate ./internal/render -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/configstate internal/render && git commit -m "feat: render DNS entities and options deterministically"
```

---

### Task 2: Kernel-verified nftables apply + client ACL screen

**Files:**
- Create: `internal/helper/ops_nft.go`, tests
- Modify: `internal/helper/protocol.go`, `internal/api/clients_handlers.go`, `web/.../clients.tsx`, tests
- Modify: `install.sh` (enables nftables service)

**Interfaces:**
- Consumes: Task 1 client sets.
- Produces helper ops:
  `nft.apply` (write sets + reload/load rules, then verify), `nft.verify` (parse `nft list table inet yasuradns_dns` / sets and verify loopback + expected members), result `{ok, details[]}`.
  APIs: `GET/PUT /api/clients` with `X-Draft-Revision`, overlap detection, lockout guard metadata (`operator_ip`, `would_exclude`).

- [ ] **Step 1: Write failing tests** — `TestNftApplyVerifiesKernelState` (fake `nft` success but verify missing set → error), `TestNftVerifyRequiresLoopbackAndOperator`, `TestClientOverlapDetected`, `TestLockoutConfirmationRequired` (PUT excluding operator IP without typed confirm → 409/`lockout_confirmation_required`), `TestLoopbackCannotBeRemoved`, `TestChinese...` no; `TestApplyNftFailureRollsBack`.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** helper typed execs of `nft -c -f`, `nft -f`, `nft list table inet yasuradns_dns`, `/usr/bin/systemctl is-enabled nftables`; fail if not enabled/verified. ACL API validates CIDRs, detects overlap, enforces typed lockout confirm and always injects loopback. Installer enables `nftables.service` and applies initial rules.

- [ ] **Step 4: Verify** — `go test ./internal/helper ./internal/api -race`, `bash -n install.sh`.

- [ ] **Step 5: Commit**

```bash
git add internal systemd install.sh && git commit -m "feat: kernel-verified nftables ACL apply with lockout guard"
```

---

### Task 3: Forwarder, resolver, hosts APIs and validation

**Files:**
- Create: `internal/api/dns_handlers.go`, tests
- Modify: `internal/configstate/state.go` as needed
- Create: `web/src/routes/{forwarder,resolver,hosts}.tsx`, components, tests

**Interfaces:**
- Consumes: Task 1 renderers.
- Produces endpoints `GET/POST/PATCH/DELETE /api/forwarders[/{id}]`, `GET/PUT /api/resolvers`, `GET/POST/PATCH/DELETE /api/hosts[/{id}]`; validators for IP, `ip#port`, DoT `tls://...`, duplicate zones/names; upstream reachability/latency test typed helper or HTTP/UDP probe (bounded).

- [ ] **Step 1: Write failing tests** — duplicate forwarder zone, invalid upstream rejected with field errors, multiple upstreams rendered, host duplicate name detection, v4/v6 tabs preview, upstream test timeout/latency result, stale revision 409, role enforcement.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** API + UI tables/forms with generated preview, clear forwarder-overrides-recursion note, apply via pending tray. Keep Lamanlabuh screen working with options/render refactor.

- [ ] **Step 4: Verify** — `go test ./internal/api`, `cd web && npm test && npm run build`.

- [ ] **Step 5: Commit**

```bash
git add internal/api web && git commit -m "feat: forwarder, resolver and hosts screens"
```

---

### Task 4: Options, SafeSearch RPZ, SNMP and startup-only confirmation

**Files:**
- Create: `internal/render/safesearch.go`, `internal/render/safesearch_test.go`, `internal/render/testdata/safesearch.rpz`
- Modify: `internal/render/options.go`, `internal/api/options_handlers.go` (new), `internal/apply/apply.go` (SNMP op), helper ops for SNMP typed service.
- Create: `web/src/routes/options.tsx`, components, tests.

**Interfaces:**
- Consumes: Task 1 options render, M1 apply classification.
- Produces endpoints `GET/PUT /api/options`; options SafeSearch, DNSSEC, SNMP community masked, do-ip6, refuse-any, query streaming, extended-statistics, cache sizes (msg/rrset/key/neg/infra) and memory estimate; `module-config` matrix; RPZ validated by `unbound-checkconf`; if RPZ unsupported, toggle disabled with reason.

- [ ] **Step 1: Write failing tests** — module matrix; SafeSearch RPZ golden valid; missing zone/template disables rather than fake; startup-only classification for cache/RPZ/extended stats/logging; SNMP missing package benign no-op; apply dialog requires restart confirmation; secret community masked and not logged; start/stop semantics ported.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** renderer/options API/UI and typed SNMP apply. Ensure apply emits restart reasons and rolls back. Query streaming option persists only with warning copy (consumed by M6).

- [ ] **Step 4: Verify** — `go test ./internal/render ./internal/api ./internal/apply -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: DNS options, SafeSearch RPZ and restart confirmation"
```

---

### Task 5: TProxy nftables config render and apply/verify/cleanup

**Files:**
- Create: `internal/render/tproxy.go`, `internal/render/testdata/tproxy.conf.golden`, tests
- Create: `internal/helper/ops_tproxy.go`, tests
- Modify: `internal/render/paths.go`, `internal/render/render.go`

**Interfaces:**
- Consumes: Task 1 state/options; helper typed exec.
- Produces:
  ```go
  func RenderTProxy(enabled bool, skip4, skip6 []string) ([]byte, error)
  ```
  Exact reference structure: `table inet mangle`, `set skip4` elements exactly as spec §8.11, `set skip6` elements exactly as spec §8.11, `chain prerouting { type filter hook prerouting priority mangle; policy accept; ... }` with skip returns and `udp dport 53 tproxy to :53 meta mark set 0x1 accept`, `tcp dport 53 tproxy to :53 meta mark set 0x1 accept`.
  Helper ops `tproxy.apply` (`nft -c -f` then `nft -f`), `tproxy.verify` (`nft list table inet mangle` checks sets/mark/tproxy chain), `tproxy.cleanup` (delete table and verify absent; do not touch `yasuradns_dns`).

- [ ] **Step 1: Write failing tests** — golden parse/contains every skip CIDR and rules; `nft -c` failure leaves active table unchanged; verify fails if table missing/duplicate/owner mismatch; cleanup removes only `inet mangle`; disabled state removes/omits config appropriately; helper rejects other tables/strings.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** renderer + typed helper operations with `nft -c -f` validation and `nft list table` verification. Never invoke shell.

- [ ] **Step 4: Verify** — `go test ./internal/render ./internal/helper -race`.

- [ ] **Step 5: Commit**

```bash
git add internal/render internal/helper && git commit -m "feat: TProxy nftables render and verified helper ops"
```

---

### Task 6: TProxy policy routing table 100, persistence and adoption

**Files:**
- Create: `internal/route/table100.go`, `internal/route/table100_test.go`
- Create: `systemd/yasuradns-tproxy-routing.service`
- Modify: `internal/helper/ops_tproxy.go` (`tproxy.routes.apply`, `tproxy.routes.verify`, `tproxy.routes.cleanup`)
- Modify: `install.sh`, `internal/deploy/templates_test.go`

**Interfaces:**
- Consumes: Task 5.
- Produces route plan/verify with typed exec of `ip`/`ip -6`:
  - v4 rule `fwmark 0x1 lookup 100` (prefer priority 32765 if adding) + route `local default dev lo scope host table 100`.
  - v6 equivalents maintained when IPv6 in use.
  - idempotent check/add; adoption of pre-existing manual entries recorded; cleanup removes yasuradns-owned entries only; persistence unit oneshot at boot invokes `yasuradns-helper tproxy-routes apply` (or helper subcommand with typed args).

- [ ] **Step 1: Write failing tests** — planned commands for empty/partial/existing manual states; duplicate prevention; IPv6 maintain; cleanup does not delete unrelated rules/tables; verify detects missing table/rule/route; unit template test asserts oneshot, After=network-pre/network-online, ExecStart typed helper and restart behavior; install enables only when applied (M4 UI toggles).

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** planner/parser around `ip rule show`, `ip route show table 100` (and -6), idempotent typed exec, persisted ownership metadata in settings. Unit calls helper binary `tproxy-routes apply` / op; no shell. Document priority 32765.

- [ ] **Step 4: Verify** — `go test ./internal/route ./internal/helper ./internal/deploy`, `bash -n install.sh`.

- [ ] **Step 5: Commit**

```bash
git add internal/route internal/helper systemd install.sh internal/deploy && git commit -m "feat: persistent TProxy routing table 100 for IPv4 and IPv6"
```

---

### Task 7: TProxy option, status API/UI and apply/rollback integration

**Files:**
- Create: `internal/api/tproxy_handlers.go`, tests
- Modify: `internal/apply/apply.go` (TProxy + transparency flags classification/steps/rollback), `internal/render/options.go` (ip-transparent/interface-automatic/udp-connect when enabled), `web/src/routes/options.tsx`, `web/src/components/dns/TProxyStatus.tsx`
- Test: `internal/apply/tproxy_test.go`, `internal/api/tproxy_test.go`, UI tests

**Interfaces:**
- Consumes: Tasks 4–6.
- Produces `GET /api/tproxy/status` (`enabled`, file sha, kernel verify details, rules table100 v4/v6, unit state); `PUT /api/options` accepts `tproxy_enabled`; apply pipeline stages/applies/verifies/rolls back files+nft+rules+unit; startup-only classifier includes transparency flag changes; UI enable toggle/status/validation explanation in Opsi.

- [ ] **Step 1: Write failing tests** — enabling performs render → checkconf → nft validate → write → activate Unbound if flags changed → apply nft → routes → verify kernel → enable unit; failure at routes rolls back nft/Unbound/files/unit; disabling runs cleanup and verifies absent; status shows drift when table/rule missing; lockout/ACL not bypassed; simulated redirected query test fixture (permitted client querying 8.8.8.8 answered with original source semantics) documented and covered by unit/helper test.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** API/status, apply steps with snapshots/rollback, unit enable/disable via typed systemctl, UI section with typed confirm for enabling/disabling when restart needed. Never report success before kernel verification.

- [ ] **Step 4: Verify** — `go test ./internal/apply ./internal/api ./internal/helper -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: TProxy option, status and verified apply rollback"
```

---

### Task 8: Bloomfilter options and startup-only memory warning

**Files:**
- Create: `internal/render/bloomfilter_test.go` (options part), modify `internal/render/options.go`, `internal/configstate/state.go` settings
- Modify: `internal/api/options_handlers.go`, `web/src/routes/options.tsx`, components, tests

**Interfaces:**
- Consumes: M2 engine support check, Task 1 options render.
- Produces settings `bloomfilter_size|interval|threshold|ratelimit`, defaults `256m/86400/200/1000`; render lines in `unbound.conf` only when supported; API returns estimated bitfield memory (`2*size`) and validation; UI section with memory warning (e.g. `256m ≈ 512 MB`), startup-only consequence, apply requires restart confirmation; if engine unsupported, options disabled with explanation (no fake).

- [ ] **Step 1: Write failing tests** — render four directives/defaults; invalid size/interval rejected; memory estimate; engine support false disables; startup-only classification; apply without confirmation 422; failed restart rolls back prior values; UI warning string.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** renderer/settings/API/UI and apply classification; engine check integration.

- [ ] **Step 4: Verify** — `go test ./internal/render ./internal/api ./internal/apply -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: bloomfilter options with memory warning and restart guard"
```

---

### Task 9: Bloomfilter manual/auto zone list

**Files:**
- Create: `internal/helper/ops_unbound.go` (zones list/remove via `unbound-control`), `internal/api/bloomfilter_handlers.go`, tests
- Modify: `internal/render/bloomfilter.go` (new), paths/render, `internal/configstate/state.go` (`bloomfilter_zones` load/restore)
- Create: `web/src/components/dns/BloomfilterZones.tsx`, tests

**Interfaces:**
- Consumes: Task 8, M2 patched engine.
- Produces endpoint list as spec §10: `GET/POST/PATCH/DELETE /api/bloomfilter/zones[/{id}]` (manual), `GET /api/bloomfilter/runtime` (auto read-only), `POST /api/bloomfilter/zones/{zone}/remove-auto` (typed helper control op, audited). Render manual zones to `/etc/unbound/bloomfilter.conf` with syntax verified against patched build (document chosen `local-zone ... bloomfilter` syntax in package doc); include from `unbound.conf`.

- [ ] **Step 1: Write failing tests** — manual zone validation/normalization/duplicate, deterministic render, checkconf validation fixture, auto list read via typed `unbound-control` parse, remove-auto calls typed op and audits, viewer/NOC role, stale revision 409, UI table separates manual vs auto and shows read-only state.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** helper ops (parse `unbound-control` output; exact command documented; no shell), renderer, API, UI. If binary lacks zone-control capability, show clear unsupported state instead of failing silently.

- [ ] **Step 4: Verify** — `go test ./internal/helper ./internal/api ./internal/render -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: bloomfilter manual and runtime zone list"
```

---

### Task 10: DNS Inspector API and screen

**Files:**
- Create: `internal/api/inspector_handlers.go`, tests; `internal/inspector/classify.go`, tests
- Create: `web/src/routes/inspector.tsx`, components, tests

**Interfaces:**
- Consumes: local resolver at `127.0.0.1:53` via `miekg/dns`; protection precedence from M3.
- Produces `POST /api/inspector` `{domain, types[]}` → per-answer table with answer, RCODE, timing, classification (`resolved|blocked|whitelisted|noanswer|nxdomain|servfail`), explanation chain (CDB hit/miss, whitelist, local-data, forwarder match, recursion); favorites CRUD `GET/POST/DELETE /api/inspector/favorites[/{id}]`; "test all types" button.

- [ ] **Step 1: Write failing tests** — classification fixtures for each class using fake DNS exchanger; blocked detection by lamanlabuh IP/HINFO/TXT BLOCKED; explanation chain precedence; favorite CRUD; timeout/error classification; UI renders verdict badge and chain, uses `127.0.0.1:53` only.

- [ ] **Step 2: Run to fail.**

- [ ] **Step 3: Implement** typed DNS query with timeout, classifier, API, UI, favorites replacing d0..d9 UX. No `shell_exec`.

- [ ] **Step 4: Verify** — `go test ./internal/inspector ./internal/api -race`, `cd web && npm test`.

- [ ] **Step 5: Commit**

```bash
git add internal web && git commit -m "feat: DNS Inspector with classification and explanation"
```

---

### Task 11: E2E coverage, docs, final verification

**Files:**
- Create: `web/e2e/dns-options.spec.ts`, extend existing tests
- Modify: `docs/runbook.md`, `README.md`

- [ ] **Step 1: Write E2E** — Clients bulk add + lockout confirmation; forwarder duplicate validation; hosts add; options SafeSearch/DNSSEC toggle with restart confirmation; bloomfilter options memory warning + restart; manual bloomfilter zone add/remove + auto list visible; TProxy enable/disable with status + validation; Inspector query returns verdict chain.

- [ ] **Step 2: Run to fail**, implement selectors/fixtures/test IDs, then pass.

- [ ] **Step 3: Document** TProxy nft/routing semantics, table 100 ownership/adoption, bloomfilter syntax/build support, nftables kernel verification, SafeSearch RPZ, option restart classification.

- [ ] **Step 4: Verify**

```bash
go build ./... && go vet ./... && go test ./...
cd web && npm test && npm run build && npm run e2e
bash -n install.sh
```

- [ ] **Step 5: Commit**

```bash
git add web docs README.md && git commit -m "test: DNS config, TProxy, bloomfilter and inspector e2e"
```

---

## Self-Review

- **Spec coverage:** §8.10 options/nftables/SafeSearch/SNMP/IPv6 scope; §8.11 TProxy exact config/flags/routes/persistence/status/cleanup; §8.12 bloomfilter options/zones; §8.6 inspector; §9 tables; §10 endpoints; §11 Opsi/Inspector/Clients/etc; §15 tests.
- **Failure modes covered:** nft kernel verify, ACL lockout guard, TProxy validation/rollback/cleanup/adoption/persistence, bloomfilter memory/restart/unsupported binary, SafeSearch inert prevention, duplicate/validation errors, no shell.
- **Not in M4:** users/2FA/fail2ban/ports/maintenance (M5), detailed metrics/live clients (M6), migration (M7).

**Definition of done:** all DNS screens operate through draft→apply; nft/TProxy/routing verified from kernel; bloomfilter options/zones work with restart guard and rollback; Inspector classifies/exclaims; full suite/e2e pass.
