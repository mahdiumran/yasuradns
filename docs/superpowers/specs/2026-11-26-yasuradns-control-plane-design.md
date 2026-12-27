---
status: approved
approved_at: 2026-11-26
revised_at: 2026-12-22
date: 2026-11-26
project: yasuradns (working directory name)
product: YasuraDNS Control Plane (v2)
supersedes-control-plane-of: /root/opencode/manage
---

> **Terminology:** throughout this document, "legacy panel" means the old PHP panel in `/root/opencode/manage`. "YasuraDNS v2"
> and "initial release" mean the new `yasuradns` control plane described here.
> Where the old text said "v1", it meant either legacy or the initial new
> release; those ambiguous uses have been corrected in this revision.

# YasuraDNS v2 — DNS Control Plane Design

## 1. Intent

Build a new control plane for the existing DNS appliance: the same
feature set, the same Unbound engine family, but without the architectural
ceiling of the current PHP panel.

The engine stays, but its build and supervision are owned by the new project:
Unbound is built reproducibly from pinned sources with both the YasuraDNS
`filter-database` patch and the open-source bloomfilter patch. The control
plane is rebuilt.

Today the panel is 50 PHP files that write loose text files, call bash
generators with `shell_exec`, and depend on a manual "Reload" click to
activate anything. The new panel owns its state in SQLite, renders Unbound
configuration deterministically, validates before activating, keeps versions
that can be rolled back, and reports what happened through live job logs.
Maintenance, security operations, TProxy, statistics, and migration are part
of the initial build, not deferred follow-ups.

Audience: Indonesian ISP / institutional NOC operators running a single
YasuraDNS box. UI language stays Indonesian. The product brand is YasuraDNS.

## 2. What exists today (verified in `manage/` and the production box)

### 2.1 The engine (keep, rebuild)

- Patched Unbound 1.26 (`bin/`), CDB hot-swap filter, whitelist `local-zone`
  that wins over the CDB, `blacklist.` apex answers for sinkholed domains
  (`lamanlabuh.conf`), HINFO/TXT legal notice records.
- The production Komdigi box runs a patched Unbound that supports both
  `filter-database:` and the `bloomfilter-*` directives
  (`bloomfilter-size`, `bloomfilter-interval`, `bloomfilter-threshold`,
  `bloomfilter-ratelimit`). Those directives come from
  [hdais/unbound-bloomfilter](https://github.com/hdais/unbound-bloomfilter),
  a BSD-3 random-subdomain-attack mitigation. The repository patch in
  `manage/` only adds `filter-database`; `manage/bin/unbound` does not
  contain bloomfilter support. Production binaries cannot be copied because
  the vendor box is user-locked; the new project therefore builds Unbound
  from source with both patches and ships a reproducible build script.
- Production baseline config (`/etc/unbound/unbound.conf`, taken from the
  Komdigi box): do-ip6 yes, cache msg 256m / rrset 640m / key 256m / neg 120m,
  infra-cache-numhosts 400000, username `daemon`, interface-automatic yes,
  ip-transparent yes, udp-connect no, access-control allow_setrd for v4/v6,
  `auth-zone` for `.`, `arpa`, `in-addr.arpa`, `ip6.arpa`, and bloomfilter
  directives. `extended-statistics` is absent there and must be enabled by
  the panel as a managed setting for response-time graphs. Legacy includes
  (`module-config.conf`, `rpz.conf`, `forwarder.conf`, `parent.conf`,
  `hosts.conf`, `lamanlabuh.conf`, `whitelist.conf`, `refuse-any.conf`) and
  `blacklist.db` remain the compatibility contract.
- `filter-database: /etc/unbound/db/blacklist.db` (~9.5M Komdigi domains),
  atomic rename on update, no reload required (patched hot remap).
- `update-blocklist` pipeline: fetch sources → normalize/dedupe → merge
  `blacklist.local.db` → validate (min domains, min bytes, HTML detection,
  anti-shrink) → build CDB in Python → atomic rename → health check. The
  legacy pipeline swaps before its health check and keeps no rollback copy;
  the new pipeline fixes that.
- nftables `yasuradns_dns` tables: silent-drop :53 for addresses outside
  `/etc/client_set` and `/etc/client6_set`.
- Reference TProxy config (`/etc/tproxy.conf` on the Komdigi box): table
  `inet mangle` with `skip4`/`skip6` reserved-address sets, and a `prerouting`
  chain at priority `mangle` that does `udp/tcp dport 53 tproxy to :53 meta
  mark set 0x1 accept` for packets not in the skip sets. It relies on
  Unbound `ip-transparent: yes`, `interface-automatic: yes`, `udp-connect: no`,
  on `ip rule fwmark 0x1 lookup 100` plus `local default dev lo scope host`
  in table 100 for IPv4, and on the IPv6 equivalent when IPv6 TProxy is used.
  On the reference box the IPv4 rule/route exist but have no evident text
  persistence source, and IPv6 TProxy rules/routes are absent. The new
  helper owns and persists all of these.
- `trustng-metrics` sampler into `/var/lib/trustng-metrics/metrics.db`.

### 2.2 The control plane (replace)

- 18 menu entries across Ringkasan / Jaringan / Proteksi / Monitor / Sistem.
- Config flow: form POST → write `*.data` / `*.db` / `*.ip` / flag file →
  run a `.sh` generator (or inline PHP write) → user clicks Reload →
  `reload.php` acts on `*.new` flags.
- State spread across ~40 text files in `/var/www/manage`, with hardcoded
  paths in PHP *and* shell scripts, and referer-string CSRF checks.
- No validation before activation, no diff preview, no versioning, no
  rollback, no audit trail, no async job progress.
- UI: server-rendered pages, inline per-page CSS, Font Awesome from CDN
  (breaks offline), jQuery, one page per task, no cross-page state.

### 2.3 What that costs the operator

- "Did my change apply?" is answered by refreshing a page and hoping.
- A bad change is discovered by users, not by the panel.
- Every list is a free-text textarea with no validation or duplicate
  detection.
- Blocking precedence (whitelist > CDB > local-data > recursion) is
  invisible, so debugging a domain means digging through config files.
- Nothing records who changed what, or what the config looked like before.

## 3. Goals

1. Full coverage of the legacy DNS control surface with no feature regression:
   dashboard, whitelist, manual blacklist, blocklist sources + update runs,
   Trust DB lookup/search, client ACL, lamanlabuh, forwarder, resolver,
   hosts, options (SafeSearch/DNSSEC/TProxy/SNMP/IPv6/bloomfilter/cache),
   statistics, live requests, activity, inspector, account, users, audit,
   maintenance, security.
2. Every change goes through one pipeline: validate → preview diff → apply →
   verify → keep a version → rollback on failure.
3. The panel is the source of truth. On-disk config is generated from it, and
   drift is detected and surfaced.
4. Operator-grade UX: pending-change tray, command palette, live data, bulk
   editing, inline validation, clear consequences, undo before apply.
5. Single self-contained control-plane binary, no PHP, no Node at runtime, no
   CDN; works on isolated appliances with memory settings sized from detected
   RAM (production cache + bloomfilter settings can exceed 1 GB and the UI
   must warn before applying them).
6. Import and migrate an existing legacy box in one guided pass without
   data loss, with a fully automated `--yes` path plus backup and rollback.
7. Own the privileged reliability fixes: helper-managed nftables apply and
   kernel verification, supervised Unbound with crash evidence, CDB validation
   and fallback, persistent TProxy routing, and lockout-safe web/SSH ports.

## 4. Non-goals

- Not a fleet manager. `dnsmanage/UNORA` stays the multi-server controller.
  (Optional later: yasuradns exposes the same JSON API so UNORA can stop using
  SSH for on-box operations. Not part of this build.)
- No authoritative DNS zones / zone file editor. Hosts + forwarders only.
- No multi-tenant or per-client policy UI beyond the client ACL.
- No raw `unbound.conf` editor in the UI. A validated custom-snippets include
  is the escape hatch.
- Panel graphs never depend on Munin. Legacy Munin is retained temporarily
  solely so the "Repair Graph" maintenance action can restart/repair it;
  long-range graphs come from the yasuradns metrics store.
- No DoH/DoT server management in the initial release (upstream DoT addresses
  in forwarders are supported).
- No network/IP/IPv6 interface, sysctl, or loopback-alias settings screen in
  the initial release. `do-ip6` remains an option, and TProxy owns only its
  own routing rules and table 100. SSH port, web port, reboot, reset,
  fail2ban, TProxy, and maintenance are **in scope** for the initial release.

## 5. Anti-goals (would make this a failure)

- A prettier panel that still writes unvalidated files and needs a manual
  reload. The apply pipeline is the product.
- Losing the blocking guarantees: whitelist must still beat the CDB, CDB
  updates must stay atomic and hot, nftables must still hide the resolver.
- Requiring internet access to render the UI (fonts, icons, charts).
- Locking the operator out: applying a client ACL or nftables set that
  excludes the current admin IP without an explicit, informed confirmation.
- Silent drift between what the panel believes and what is on disk.
- A destructive action with no audit record and no recovery path.

## 6. Constraints

- Target: Debian 12 x86_64, existing legacy appliances, same box as
  Unbound. Keep web port **40443** by default so bookmarks and firewall rules
  survive; the port is changeable from the Security screen with full
  validate/test/restart/verify/rollback guards (default SSH port **22**,
  also changeable). nginx stays the TLS front end (it is already installed and
  also serves Munin); the Go app binds `127.0.0.1:8090` behind it.
- Unbound must be a pinned reproducible build from upstream sources with both
  `filter-database` and `bloomfilter-*` patches. The installed binary must be
  verified at install and before apply for both directives; the project never
  depends on the locked Komdigi binaries.
- Keep `/etc/unbound/` file names the patched Unbound includes expect
  (`unbound.conf`, `lamanlabuh.conf`, `whitelist.conf`, `forwarder.conf`,
  `parent.conf`, `hosts.conf`, `module-config.conf`, `rpz.conf`,
  `refuse-any.conf`), and keep `/etc/unbound/db/blacklist.db` as the CDB
  plus `blacklist.db.prev` as the fallback copy.
- Keep nftables includes `/etc/client_set` and `/etc/client6_set`. TProxy owns
  `/etc/tproxy.conf` (equivalent to the reference) plus its policy-routing
  rules and table 100; `yasuradns_dns` remains the ACL enforcement table.
- `www-data` currently needs group `unbound` for the control socket; the new
  panel uses a dedicated user that keeps that group membership.
- Existing `systemctl` path quirk: on these images `systemctl` is
  `/usr/bin/systemctl`; never `/usr/sbin/systemctl`.
- Go 1.25 is already the workspace convention (mcnvpn, dnsmanage,
  multi-tools-network).
- The repository is a greenfield directory: `/root/opencode/yasuradns` (currently
  docs only).

## 7. Approaches considered

### 7.1 Application stack

| Approach | Trade-off | Verdict |
|---|---|---|
| **Go + embedded React/TS SPA** | Single static binary, no runtime deps, rich client flows, matches workspace convention. Cost: a build step and a small Go↔TS contract to maintain. | **Chosen** |
| Go + server-rendered templates + htmx | Least JS, but every flow is a round-trip — the same ceiling we are leaving PHP to escape. | Rejected |
| Next.js + Node API | Best-known FE ergonomics in this workspace (mcnvpn), but adds a Node runtime and a second service on a constrained appliance, plus a second language for the privileged side. | Rejected |

Chosen stack: Go 1.25 (stdlib router, `modernc.org/sqlite`, `argon2`,
`miekg/dns`) plus a React/TypeScript SPA embedded with `embed.FS`.

Frontend stack (all assets bundled — nothing from a CDN):

| Concern | Choice | Why |
|---|---|---|
| Framework | **React 19 + TypeScript** | Largest component ecosystem; team familiarity; no SSR needed behind auth on an appliance. |
| Build | **Vite** → `dist/` → `go:embed` | Fast dev server with API proxy; one static output, no Node at runtime. |
| Routing | **TanStack Router** | Typed routes *and* typed search params — filters/pagination in the URL, which admin screens need. |
| Server state | **TanStack Query** | Caching, mutations, invalidation, retries, optimistic updates; pairs with SSE-driven invalidation. |
| Styling | **Tailwind CSS v4 + CSS variables** | M2C tokens as variables (light/dark/system); no per-page CSS like the PHP panel. |
| Components | **shadcn/ui pattern on Radix primitives** | Accessible dialogs/menus/tabs/tooltips, vendored into the repo and restyled to YasuraDNS tokens — no generic library look, no lock-in. |
| Forms | **React Hook Form + Zod** | Client-side mirror of server validation; Go stays authoritative. |
| Tables | **TanStack Table (headless)** | Sorting/filtering/selection on our own markup, including bulk-paste and undo-friendly rows. |
| Charts | **uPlot + custom SVG sparklines** | ~40 KB, canvas, built for time series; theme-aware; far lighter than Recharts. |
| Icons | **lucide-react** | Tree-shaken inline SVG; replaces the Font Awesome CDN import that breaks offline. |
| Toasts | **Sonner** (restyled) | Predictable queueing/stacking; used for job starts, applies, undo. |
| Command palette | **cmdk** in a Radix Dialog | `Ctrl/⌘ K` navigation and actions. |
| Diff view | server-computed unified diff + small renderer | No client diff library; the apply dialog shows exactly what will change. |
| Fonts | **@fontsource** Inter / Space Grotesk / JetBrains Mono | Self-hosted woff2, offline-safe. |
| Unit tests | **Vitest + React Testing Library** | Same Vite pipeline. |
| E2E | **Playwright** | Against the Go server in rooted/simulated mode. |

Explicitly not used: Next.js/SSR (Node runtime, no SEO benefit), MUI/AntD/
Chakra (heavy, generic look, hard to match M2C), AG Grid, Redux, any CDN
asset.

The Go server serves `index.html` for non-API routes (SPA fallback) and the
content-hashed assets with immutable caching; nginx only proxies and adds
compression/headers.

### 7.2 Configuration ownership

| Approach | Trade-off | Verdict |
|---|---|---|
| **Panel owns full state; renders managed files deterministically; versions + rollback** | Removes the text-file/flag-file model entirely; enables diff preview and rollback. Cost: an importer for existing boxes and a renderer that must reproduce today's semantics exactly. | **Chosen** |
| Keep the existing file contract, swap only the UI | Zero migration, but inherits flag files, loose types, and no transaction — the limitation we are removing. | Rejected |
| Direct `unbound-control set_option` calls at runtime | No files, but volatile across restarts, limited option coverage, and unauditable. | Rejected (only used for stats reset) |

### 7.3 Activation model

| Approach | Trade-off | Verdict |
|---|---|---|
| **Draft state + explicit Apply with diff, health check, auto-rollback** | Safe, auditable, operator-visible. Cost: two states (draft vs applied) the UI must always communicate. | **Chosen** |
| Apply on every save (current behavior + reload) | Fast but unsafe; no preview; a typo takes DNS down. | Rejected |
| Cron-based reconciliation | Eventually consistent, unexplainable during an incident. | Rejected |

## 8. Architecture

### 8.1 Processes and privilege boundary

```
Browser ──HTTPS:web-port──► nginx (TLS, default 40443, configurable)
                          │  reverse proxy, security headers, static caching
                          ▼  127.0.0.1:8090
                        yasuradns (Go, user "yasuradns", group "unbound")
                          │  embedded SPA, JSON API, SSE
                          │  SQLite /var/lib/yasuradns/yasuradns.db
                          │
                          ├──Unix socket /run/yasuradns/helper.sock (0660)
                          ▼
                        yasuradns-helper (root, systemd)
                          │  typed operations, no shell, no user strings
                          ├─ render + patched unbound-checkconf + atomic file swap
                          ├─ unbound-control reload / stats / lookup / zones
                          ├─ Unbound supervision, crash evidence, CDB fallback
                          ├─ nftables apply + kernel-state verification
                          ├─ TProxy nft rules + policy-routing table 100 (v4/v6)
                          ├─ blocklist build/validate/swap/rollback
                          ├─ fail2ban: read banned, unban, whitelist, jail config
                          ├─ port changes: validate, apply, verify, rollback
                          ├─ maintenance: reload, restart, repair graph, reset, reboot
                          ├─ legacy import scan/apply/migrate read-only
                          └─ scoped root ops only; never arbitrary shell
```

- nginx stays the only public TLS listener, on the configured web port
  (default `:40443`), and keeps the existing `/etc/nginx/ssl/yasuradns.crt`
  path. It also continues to serve Munin temporarily for the Repair Graph
  maintenance action; yasuradns charts do not read Munin.
- The Go process binds `127.0.0.1:8090` only and is never reachable directly
  from the network.
- The web process never runs as root and never writes `/etc`.
- The helper is the only root component. Its protocol is a closed enum of
  operations with typed payloads; it never invokes `sh -c` and never
  interpolates user strings into commands.
- The helper verifies the peer UID and a shared secret from
  `/run/yasuradns/helper.token` (root:unbound, 0640).
- All long-running components are systemd units: `yasuradns.service`,
  `yasuradns-helper.service`, a yasuradns drop-in supervising `unbound.service`
  (`Restart=always`, bounded restart policy), `yasuradns-tproxy-routing.service`
  (boot-time idempotent route restore), metrics and blocklist timers.
  `yasuradns.service` also has `Restart=always`.
- Privileged failures never look like success: nftables, TProxy routing,
  Unbound, ports, and CDB swaps are verified from runtime/kernel state and
  emit events on failure.

### 8.2 Configuration model

SQLite is the source of truth. Two revisions are tracked:

- **draft** — the live entity tables plus settings, mutated by every UI edit;
  never touches `/etc`.
- **applied** — an immutable revision snapshot of the *logical state* (not
  just the rendered files).

`draft != applied` is what the pending-change tray counts. The UI never "just
saves"; it either saves to draft (cheap, instant) or applies the draft
(deliberate, with a job).

Because the appliance has a single operator team, there is **one shared
draft**, not per-user drafts. Concurrent edits are protected by an optimistic
revision number: a stale write returns 409 with the current state, and the UI
shows "data berubah, muat ulang".

A revision stores `state_json` (every entity row and setting that participates
in config) **and** `files_json` (the rendered output, for diff/audit). This
fixes the rollback consistency problem:

- **Discard draft** = copy the applied revision's `state_json` back into the
  draft tables.
- **Rollback / re-apply an old version** = materialize that revision's
  `state_json` into a new draft and run it through the normal apply pipeline.
  It is never a blind file restore, so the database and `/etc` can never
  disagree after a rollback, and the rollback is itself auditable and
  reversible.
- `files_json` is kept so a rollback can show exactly what the old config
  looked like and so drift detection has an expected hash per file.

The renderer is a pure Go package: `(state, options) → map[path][]byte`,
parameterized by a filesystem root so the same renderer can produce a staging
tree for validation and the real tree for activation. Every generated file
starts with a static header:

```
# GENERATED BY YASURADNS CONTROL PLANE — DO NOT EDIT
```

The revision number and applied timestamp are **not** written into the files.
They live in the database and the API. A header that changes on every apply
would make every render differ from the previous one, breaking no-op detection
and filling the diff preview with header noise.

Managed files:

| File | Source of truth |
|---|---|
| `unbound.conf` | settings (server/threads/cache/hardening/ACL/private-address/bloomfilter/remote-control) |
| `module-config.conf` | DNSSEC + SafeSearch modules |
| `lamanlabuh.conf` | lamanlabuh IPs (A/AAAA apex of `blacklist.`) |
| `whitelist.conf` | `local-zone: "<d>." whitelist` per domain |
| `forwarder.conf` | forwarder zones |
| `parent.conf` | global forwarder (`.`) |
| `hosts.conf` | hosts entries → `local-data` |
| `rpz.conf` | SafeSearch RPZ (unchanged semantics) |
| `refuse-any.conf` | static-ish include kept for parity |
| `bloomfilter.conf` | manual bloomfilter zones (rendered syntax verified against the patched build) |
| `/etc/client_set`, `/etc/client6_set` | client ACL elements |
| `/etc/tproxy.conf` | TProxy state: `inet mangle` skip4/skip6 + prerouting tproxy chain |
| `/etc/fail2ban/jail.d/yasuradns.local` | SSH jail settings, enabled state, ignoreip whitelist |
| `panel-custom.conf` | operator-supplied validated snippet (last include) |

Port changes (nginx web port and sshd SSH port) and the TProxy policy-routing
rules/table 100 are applied through typed helper operations with their own
staging files under `/etc/yasuradns/`; they are versioned in the same revision
snapshot and verified from runtime state. Legacy unmanaged includes found in
an existing `unbound.conf` are listed during import and shown in the UI as
"di luar panel"; they are preserved by copying them into the applied version
instead of being silently dropped.

**Drift detection:** on every load of `/api/overview` and on a 60-second
tick, the helper hashes the managed files and compares them to the applied
version. A mismatch raises a persistent banner with a diff and two actions:
"adopsi ke panel" (import as new draft) or "terapkan ulang versi panel".
Runtime state that has no file (nftables table/sets, TProxy rule/route table
100, listening ports) is checked by typed helper probes and reported as a
separate drift/health indicator when it does not match the applied intent.

### 8.3 Apply pipeline (the core of the product)

```
Apply clicked
  → create job (type=apply, revision=N, actor)
  → render staging tree /var/lib/yasuradns/staging/<job>/etc/unbound
    (+ staged tproxy.conf, bloomfilter.conf, client sets, fail2ban drop-in)
  → patched unbound-checkconf staging/unbound.conf   (hard stop on failure)
  → classify the change: reload-safe vs startup-only
      reload-safe: local-zone/local-data/forward/include/ACL text,
                   whitelist, forwarder, hosts, lamanlabuh, bloomfilter zones
                   when supported at runtime, fail2ban reload/reload config
      startup-only: module-config, RPZ, remote-control, cache sizes,
                    bloomfilter-*, logging, num-threads, listener/transparency
                    settings, TProxy transparency flags
  → snapshot current managed files → versions/<new-id>/
  → write each file: same-dir temp → fsync → rename (0644 root:unbound)
  → if CDB-affecting local blacklist changed: build+validate CDB in staging,
    snapshot active to blacklist.db.prev, swap atomically, probe; on failure
    restore .prev, record evidence, stop apply
  → activation:
      reload-safe  → unbound-control reload
      startup-only → restart supervised Unbound (see outage policy below)
  → verify: control socket responds; blocked probe returns a lamanlabuh IP
            when a lamanlabuh A record exists (hard); allowed probe resolves
            (soft warning by default); Unbound remained up under supervision
  → if client ACL or TProxy state changed: render/apply nftables + TProxy
    rules and policy-routing (v4/v6 table 100), verify kernel state from
    nft/ip rule/ip route; restart/reload fail2ban when needed
  → verify operator source IP still permitted and loopback still allowed
    (lockout guard, typed confirmation if it would be excluded)
  → if SNMP changed: enable/disable + start/stop with benign "not installed"
    handling (port the current `trustng_service_command` semantics)
  → mark revision applied, write audit row, emit event, close job
```

Every step streams to the job log over SSE. The same job view is reused by
blocklist updates, imports, and keyword searches.

**Takeover guard.** Because yasuradns owns the whole managed config, applying to a
box that still has a hand-written `unbound.conf` would silently drop includes
the panel does not model. Until the importer ships, Apply refuses when the
existing `unbound.conf` lacks the generated header, and tells the operator an
import is required. Only dev/simulated mode may explicitly allow takeover.

**Outage policy.** Startup-only changes cannot be applied by reload without
lying to the operator. The apply dialog names each one, states that Unbound
will restart and DNS pauses for roughly 2–5 seconds, and requires an explicit
confirmation checkbox before the job starts. If any startup-only change is
present, the job includes the restart and the health check. Rollback on
failure is automatic. (Policy confirmed with the human partner — see §17.)

**Verification policy.** The blocked probe is a hard failure only when a
lamanlabuh A record exists, because that check is entirely local. The allowed
probe is a soft warning by default (isolated appliances have no working
upstream); an admin setting can promote it to a hard failure. "Applied but
connectivity unverified" is a valid terminal state and is shown as such, never
as a silent success.

Rollback = re-apply a stored revision's logical state through the same
pipeline (audited, health-checked, itself reversible).

### 8.4 Blocklist pipeline (Go, no Python)

Replace `update-blocklist` + `create_domain_cdb.py` with a helper operation:

1. Fetch each enabled source (HTTPS allowlist of configured hosts, timeout,
   retry, size cap).
2. Normalize: trim, lowercase, strip trailing dot, reject invalid domain/URL
   syntax, dedupe.
3. Merge local blacklist (domains + URLs; URLs reduced to their host for the
   CDB while kept for the URL list view).
4. Validate: min domains (default 1000), min bytes, HTML/error-page detection,
   anti-shrink vs active count (default 20%).
5. Build CDB directly in Go (cdb "cdb_make" format) to
   `/var/lib/yasuradns/staging/blocklist/blacklist.db.new`.
6. Validate the staged CDB before any swap: read a sample/known domain through
   the CDB reader, confirm count/bytes within bounds, and run the patched
   Unbound `unbound-checkconf`/probe path when applicable.
7. Write `trust.count`; update `trust.txt` via streaming copy (needed for
   bounded keyword search and legacy compatibility) in staging.
8. Snapshot the active CDB to `blacklist.db.prev` (fsync + atomic rename).
9. Atomic swap the staged CDB into `/etc/unbound/db/blacklist.db`
   (`chown unbound:unbound`, fsync); hot remap is detected by the patched
   engine without requiring reload.
10. Post-swap health check: a known blocked domain returns the lamanlabuh IP;
    a known allowed domain resolves. If the post-swap probe fails, swap
    `blacklist.db.prev` back, re-verify, record the failed evidence in the run
    and events, and report the failure. A failed build never reaches the swap.
11. If Unbound crashes or becomes unresponsive during/after a CDB swap or apply,
    the supervisor restarts it and records crash evidence (journal/coredump,
    last log lines, revision/job id, CDB file hashes) as an event for later
    diagnosis.
12. Persist run summary + log; emit event. Failure never leaves an unhealthy
    active CDB and never loses the previous copy.

**Source snapshot and CDB retention.** A successful fetch stores the
normalized upstream list at `/var/lib/yasuradns/blocklist/source.norm` with
metadata (size, count, fetched-at, source results). Local blacklist edits do
**not** refetch: the apply job rebuilds the CDB from `source.norm` + current
local entries, which is fast and deterministic. The active CDB stays at
`blacklist.db`; the previous build is kept at `blacklist.db.prev` so a bad
merge can be swapped back without a network fetch. One previous CDB is
retained by default (each is hundreds of MB on this appliance); retention is a
setting and the UI shows estimated disk usage before a build. A full fetch
runs on the timer or on demand.

Scheduled by `yasuradns-blocklist.timer` (02:00 and 14:00 + randomized 30m),
and runnable from the UI as a job. The legacy `update-blocklist.timer` is
disabled by the installer after cutover to prevent double runs.

**Trust DB screen:**
- Exact domain lookup is O(1) against the CDB and also checks local lists and
  whitelist to produce a precedence verdict.
- Keyword search streams `trust.txt` with a result cap and timeout, as a job
  with progressive results — reproduced from today's grep UX, without
  `shell_exec`.

### 8.5 Metrics, statistics, live requests

- Sampler subcommand + `yasuradns-metrics.timer` writes one row every 60 s:
  Unbound totals/deltas (total queries, blacklist/blocked hits, allowed
  queries, cache hits/misses, recursion, DNSSEC, TCP/UDP counts), response-time
  percentiles from `extended-statistics`, live client count, RSS, CPU %, load,
  disk, temperature when available. `extended-statistics: yes` is a managed
  setting enabled by default so response-time graphs have data.
- Retention: raw 7 days, 1-minute rollups 30 days, 1-hour rollups 1 year.
- Dashboard and Statistik read rollups over HTTP; live counters stream over
  SSE (`stats_noreset` deltas).
- Statistics UI is reorganised around operator questions: a total-queries box;
  cache-performance chart (hit ratio, hits vs misses); allowed-vs-blocked
  pie/donut; response-time graph (p50/p95/p99 over time); live-clients table
  and count (client IP, active requests/elapsed, query rate where available);
  remaining useful Unbound counters (recursion, DNSSEC, SERVFAIL, TCP/UDP,
  cache memory) grouped with deltas and sparklines.
- **Live requests and live clients** default to the same mechanism the
  current panel uses: `unbound-control dump_requestlist` plus runtime client
  data, parsed into tables and refreshed on demand/SSE poll (no extra disk
  I/O). A true streaming mode is an explicit opt-in setting: it enables
  `log-queries`, writes to a size-capped dedicated log, and a tailer feeds a
  2,000-entry in-memory ring buffer with filters. The UI states the I/O cost
  and degrades to the snapshot view when the setting is off. Streaming is not
  required for the page to be useful.

### 8.6 DNS Inspector

- Query the local resolver explicitly at `127.0.0.1:53` (never the system
  resolver — `resolv.conf` on these boxes is overwritten by other tooling).
- For a domain + type: collect answers, RCODE, timing, then classify:
  `resolved`, `blocked` (A/AAAA equals a lamanlabuh IP, or HINFO/TXT contains
  `BLOCKED`), `whitelisted`, `noanswer`, `nxdomain`, `servfail`.
- Explanation panel: CDB hit/miss (Go CDB lookup), whitelist match
  (suffix match over whitelist entries), local-data (hosts), forwarder zone
  match, and the effective precedence in one sentence.
- Saved favorites replace `d0.dig`..`d9.dig`; "test all types" replaces the
  ten-query shell script.

### 8.7 Importer and migration script

- Detects `/var/www/manage` and reads legacy files read-only.
- Produces a dry-run report per source: file → parsed entries → target table →
  skipped/invalid lines with reasons.
- Maps: whitelist, local blacklist (+ URL list if present), clients, lamanlabuh,
  forwarder, resolver, hosts, option flags (including TProxy, SafeSearch,
  DNSSEC, SNMP, do-ip6, SafeSearch RPZ), bloomfilter options/zones if present,
  blocklist sources, dig favorites, maintenance/fail2ban/port settings where
  safely readable, and users.
- **Auth source of truth:** `/var/lib/trustng-auth/auth.db`, not `.htpasswd`
  (the legacy panel stopped writing `.htpasswd` when it moved to SQLite, so
  that file can be stale). `.htpasswd` is only a fallback when `auth.db` does
  not exist. All users are imported; bcrypt (`PASSWORD_DEFAULT` on PHP 8.2)
  and APR1 hashes are both verified, then rehashed to Argon2id on the next
  successful login. Lockout history is not imported. The first-run wizard's
  admin password is authoritative and is never overwritten by an imported
  hash — this is the primary cutover lockout guard. Imported roles map to the
  new `superuser`/`noc`/`viewer` roles with a review step.
- **`unbound.conf` seeding:** modeled directives are read from the live config
  and used as the initial settings, not replaced by product defaults. This
  includes `cookie-secret`, cache sizes, `num-threads`, outgoing port
  avoids, access-control, trust-anchor path, logfile/pidfile, interface and
  transparency flags, auth-zones, and the four `bloomfilter-*` directives
  (only if the installed patched binary reports support). Directives the panel
  does not model are preserved verbatim in `panel-custom.conf`. Any directive
  name the panel *does* model is excluded from the snippet (with a report
  line) so the first `unbound-checkconf` cannot fail on a duplicate.
- Legacy metrics history is not migrated; the wizard says so and starts a new
  metrics series.
- Import lands as a **draft**, reviewed and applied through the normal
  pipeline. Legacy files are never modified or deleted.
- **Full migration command:** `yasuradns migrate` wraps scan → report → backup →
  import draft → optional apply/verify. By default it is semi-automatic:
  prints the report and requires explicit confirmation. `yasuradns migrate --yes`
  runs the full flow unattended for automation. Both paths write a backup
  tarball of the legacy webroot/config/DB before changing anything, preserve
  all legacy files, and provide a documented rollback (restore yasuradns DB/files
  and re-enable legacy panel/timers without touching the legacy data).

### 8.8 Auth, roles, 2FA, audit

- Argon2id password hashes; server-side sessions (random 256-bit token,
  SHA-256 at rest), cookies `HttpOnly; SameSite=Strict; Secure` (Secure when
  TLS is on), absolute + sliding expiry.
- Roles:
  - `superuser` — everything, including users, security (ports, fail2ban,
    lockout), import/migration, rollback, reset/reboot, audit.
  - `noc` — daily DNS operations: whitelist/blacklist/blocklist, clients,
    lamanlabuh, forwarder, resolver, hosts, options, TProxy, bloomfilter,
    inspector, statistics, and routine maintenance (reload, restart Unbound,
    update blocklist). No user management, security settings, import,
    rollback, reset/reboot, or destructive maintenance.
  - `viewer` — read-only, retained for flexibility.
- User management screen is tidy: list with role, 2FA status, enabled/disabled,
  active sessions; create/edit, change role, reset password, disable, revoke
  sessions.
- **Profile:** change password, manage 2FA, list/end active sessions.
- **Optional TOTP 2FA per account:** local authenticator-compatible QR
  (generated locally, no CDN; secret/URI shown only once during enrollment),
  recovery codes, enable/disable require password verification, login becomes
  two-step. Secrets are never returned by normal API responses and every action
  is audited.
- **Login lockout list:** Security screen shows IPs currently locked out by
  failed panel logins (from `login_attempts`), failures count, last attempt,
  remaining lock time, status; actions unlock/reset and add to whitelist are
  audited. Account-disabled state stays in the Users screen, not this list.
- CSRF: per-session token header on all mutations, plus SameSite cookies and
  an origin check. No referer-string matching.
- Login lockout: 5 failures / 15 minutes per IP, recorded.
- Audit: every mutation and every apply/rollback/import/blocklist run records
  actor, IP, action, entity, before/after (hashed + diff summary), job id.
  Secrets are never returned by the API except the one-time 2FA enrollment
  material.

### 8.9 TLS, nginx, and serving

- **nginx is the front end**, unchanged in role: it owns the configured web
  port (default `:40443`) and the existing certificate path
  `/etc/nginx/ssl/yasuradns.crt`. The installer upgrades that cert in place with
  SANs for the hostname and all local IPs (the legacy `CN=trustng.local` cert
  has no SANs) and prints the SHA-256 fingerprint. An operator-supplied
  certificate can replace it.
- nginx proxies `location /` to `http://127.0.0.1:8090` with
  `proxy_http_version 1.1`, `Connection: ""`, `proxy_buffering off` (SSE),
  `proxy_read_timeout 3600s`, and standard `X-Forwarded-*` headers. The app
  trusts proxy headers only from loopback.
- Legacy paths stay meaningful: `/munin/` keeps its alias/auth_request block
  temporarily so the Repair Graph maintenance action remains available. PHP-FPM
  and the legacy webroot are disabled at cutover but not deleted.
- The Go server rejects non-loopback peers and serves the embedded SPA with
  immutable, content-hashed assets. nginx adds gzip/brotli and static caching.
- Security headers (CSP self-only/no inline script, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`,
  optional HSTS) are set at nginx, with the app also emitting them so a
  future direct-TLS mode stays safe.
- No external requests from the browser; all fonts/icons/charts are bundled.
- **Web/SSH port change flow** (Security screen): validate port range and
  collision, render staging config, run `nginx -t` / `sshd -t`, create a
  rollback copy, apply, reload/restart the service, verify the new port is
  listening and the old one is not, and verify the current admin connection
  remains possible (lockout guard). Failure restores the previous config and
  service automatically; both actions are typed-confirmed and audited.

### 8.10 Layer ownership and option scope

- **Client ACL:** nftables is the enforcement layer, exactly as today. The
  client list writes only `/etc/client_set` and `/etc/client6_set`; Unbound
  keeps a permissive `access-control` so recursion policy and firewall policy
  never fight. Loopback (`127.0.0.0/8`, `::1/128`) is always present and
  cannot be removed from the UI; the helper's own probes depend on it. The
  lockout guard compares the operator's current source IP against the *new*
  nftables set and requires a typed confirmation if the IP would be excluded.
  `access-control` remains an advanced setting, and narrowing it raises a
  separate warning. Every nftables apply is followed by a kernel-state check of
  the `yasuradns_dns` table and sets; a failed check is a failed apply.
- **nftables boot/apply:** `nftables.service` is enabled at boot; the helper
  loads and verifies the rules instead of relying on `sudo` service calls.
  The operator IP and loopback are always allowed unless the explicit typed
  lockout confirmation is given.
- **SafeSearch:** the legacy toggle writes an RPZ reference to
  `/etc/unbound/rpz.safesearch`, a zonefile that is not in the repository and
  not created by `install.sh` — so on a fresh box the toggle is inert. The
  initial release ships a panel-rendered, versioned SafeSearch RPZ zone
  (validated with `unbound-checkconf`) so the toggle actually filters. If the
  zone cannot be generated, the toggle is disabled with an explanation instead
  of pretending.
- **TProxy:** real feature in the initial release (see §8.11), including
  options, state, rendered `/etc/tproxy.conf`, routing persistence, cleanup,
  status, and apply/rollback integration.
- **Bloomfilter:** real feature in the initial release (see §8.12): four
  server options plus manual/auto zone list and enable/disable controls.
- **IPv6:** the panel exposes the Unbound `do-ip6` switch only. Interfaces,
  sysctl, and loopback aliases are not settings in this build (explicitly not
  required now). TProxy still manages its v4/v6 policy routes when enabled.
- **SNMP:** manages the community string and enable/disable; a missing
  `snmpd` package is a benign no-op (ported from the current
  `trustng_service_command` behavior), never a failed apply.

### 8.11 TProxy (transparent DNS interception)

YasuraDNS sits behind Juniper filters that redirect DNS queries (original
destination IP preserved) to the box. TProxy makes Unbound answer those
queries transparently.

- **Managed nftables config** `/etc/tproxy.conf`, equivalent to the Komdigi
  reference box:
  - `table inet mangle`
  - `set skip4` (`typeof ip daddr`, interval) containing the reference
    reserved/private ranges: `0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10,
    127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
    192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
    203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4`.
  - `set skip6` (`typeof ip6 daddr`, interval) containing `::`, `::1`,
    `::ffff:0:0:0/96`, `64:ff9b::/96`, `100::/64`, `2001::/32`,
    `2001:20::/28`, `2001:db8::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`,
    `ff00::/8`.
  - `chain prerouting { type filter hook prerouting priority mangle; policy
    accept; }` with skip returns, then `udp dport 53 tproxy to :53 meta mark
    set 0x1 accept` and `tcp dport 53 tproxy to :53 meta mark set 0x1 accept`.
- **Unbound requirements:** when TProxy is enabled, render `ip-transparent:
  yes`, `interface-automatic: yes`, `udp-connect: no` (the production
  baseline already matches this), with port 53 and the compatible
  access-control. If TProxy is disabled, those transparency flags are not
  required but are harmless if the operator seeded them from live config.
- **Policy routing:** helper owns kernel state for both families:
  - IPv4: `ip rule fwmark 0x1 lookup 100` (prefer priority 32765) and
    `ip route add local default dev lo scope host table 100`.
  - IPv6: `ip -6 rule fwmark 0x1 lookup 100` and `ip -6 route add local
    default dev lo scope host table 100`, maintained when IPv6 is in use.
  - Idempotent: check and add rather than duplicating rules; remove only the
    yasuradns-owned mark/table entries when TProxy is disabled.
  - Persistent across reboot via `yasuradns-tproxy-routing.service` (or equivalent
    systemd network/pre-up hook) invoking the helper's typed route operation;
    the unit is installed/disabled with TProxy state.
  - If an operator already created the same rule/route manually, adoption is
    recorded and cleanup does not remove entries it did not create (or marks
    them as panel-owned after explicit adoption).
- **Interaction with ACL/nftables:** the mangle chain runs at prerouting
  priority mangle before the filter hook; the `skip4`/`skip6` sets keep
  private/reserved destinations on normal delivery, and the separate
  `yasuradns_dns` ACL tables still enforce allowed clients. TProxy does not
  replace or bypass the client ACL.
- **Apply/status:** validate `/etc/tproxy.conf` with `nft -c -f`, validate
  Unbound with patched `unbound-checkconf`, apply rules and routing via helper,
  verify from kernel (`nft list table inet mangle`, `ip rule show`,
  `ip route show table 100`, IPv6 equivalents), and expose status. Any failure
  rolls back files/rules/routes and reports failure; disabling removes the
  mangle table, routing state, and persistent unit.
- **Test:** with TProxy enabled, a permitted client querying a public resolver
  IP (for example `8.8.8.8:53`) is transparently answered by Unbound with the
  original destination as the reply source, while a query to a skip-set address
  is not captured.

### 8.12 Unbound engine build, supervision, bloomfilter

- **Reproducible build:** `src/unbound/` or a pinned, checksum-verified build
  script builds upstream Unbound 1.26 with `patches/filterdb.patch` plus a
  bloomfilter patch ported from `hdais/unbound-bloomfilter` and verified
  against the pinned version. The build is reproducible and runs the upstream
  test/checkconf smoke. The installer installs the pinned binaries or builds
  them from the local source tarball/checksum; it refuses a binary that lacks
  either `filter-database` or `bloomfilter-*` support.
- **Supervision:** yasuradns ships a systemd drop-in for `unbound.service` with
  `Restart=always` and bounded `RestartSec`/start-limit, so a crashed Unbound
  comes back automatically. The helper also verifies the unit is enabled and
  supervised as part of health checks. Each crash/restart emits a panel event
  and records evidence: recent journal lines, coredump availability, last
  active revision/job id, CDB hash, and whether a CDB swap was in progress.
- **Bloomfilter options (managed in Opsi):**
  - `bloomfilter-size` (production default `256m`; warning that the two
    alternating bitfields consume about 2× the value, so `256m` ≈ 512 MB RAM),
  - `bloomfilter-interval` (`86400`),
  - `bloomfilter-threshold` (`200`),
  - `bloomfilter-ratelimit` (`1000`).
  Changing these is startup-only; the apply dialog must warn that Unbound will
  restart and require explicit confirmation, then health-check and roll back.
- **Bloomfilter zones list:** shows manual zones (stored in the panel and
  rendered into `bloomfilter.conf` after validating the directive syntax
  against the patched build) and auto-detected runtime zones (read-only,
  obtained through a typed `unbound-control` operation), with add/remove
  manual actions through the apply pipeline; auto zones may be removed via a
  typed helper control operation if supported, audited and reported.
- **CDB safety:** see §8.4 — validate before swap, keep `blacklist.db.prev`,
  post-swap health check, automatic fallback, and crash evidence.
- **Post-restart verification:** health check confirms control socket, process
  state supervised (not a one-shot exit), blocked/allowed probes, and emits a
  clear terminal state; startup-only failures roll back through the normal
  apply pipeline.

### 8.13 Security operations: fail2ban, lockout list, ports

- **Fail2ban (SSH jail):** managed from the Security screen:
  - view currently banned IPs from the SSH jail, with remaining ban time and
    reason/count if available;
  - unban an IP (audited);
  - add/remove whitelist entries (IP/CIDR) that render into `ignoreip`;
  - manage jail-time settings `enabled`, `bantime`, `findtime`, `maxretry`
    through a hierarchical menu (Security → Fail2ban → SSH jail → settings);
  - validate config (`fail2ban-client -t` / syntax check), write atomically,
    reload fail2ban, verify jail active and settings read back from
    `fail2ban-client`, rollback on failure.
  - missing fail2ban package is reported clearly (not a silent failed apply);
    panel login lockout remains its own built-in mechanism.
- **Panel login lockout list:** list IPs currently locked out from failed
  panel logins (from `login_attempts`, 5 failures/15 min), failures count,
  last attempt, remaining time, status; actions unlock/reset and add to
  fail2ban whitelist; audited. Accounts disabled/non-active are shown in the
  Users screen, not here.
- **Web/SSH port change:** default web `40443`, SSH `22`; validation,
  staging, syntax tests, service reload/restart, listening verification,
  lockout guard (current admin session/source; ensure SSH config remains
  valid), comparing old/new listeners, automatic rollback, typed confirmation
  and audit. Details in §8.9.

### 8.14 Maintenance and reset semantics

Maintenance screen includes all legacy actions via typed helper operations,
with consequence dialogs and typed confirmation where destructive:

- **Reload** — `unbound-control reload`, verify control response / no syntax
  conflict; job log.
- **Restart Unbound** — restart supervised unit, wait for healthy state;
  if it fails, report and record crash evidence.
- **Update Blacklist** — run the blocklist job (§8.4) with validation and
  fallback.
- **Repair Graph** — temporarily retained legacy Munin graph repair/restart
  action, executed via helper with benign "not installed" handling.
- **Reset** — reset panel/DNS configuration to fresh-install defaults only.
  It does **not** touch OS network configuration, SSH keys/port, user
  accounts, or the admin password, and it does **not** restore the legacy
  default `admin`/`trust-ng` credentials. Reset is a typed-confirmation job
  that snapshots/backs up current state, restores default managed DNS/panel
  state through the apply pipeline with verification, and is audited;
  previous revision remains available for rollback.
- **Reboot** — separate typed-confirmation action; schedules a system reboot
  via helper, records audit/event before reboot and reports that UI will
  disconnect; never bundled with Reload/Restart.
- Every action records actor, IP, job id, result, and before/after summary;
  destructive ones require typed phrase or typed confirmation from the UI.

## 9. Data model (SQLite)

```
schema_migrations(version, applied_at)
users(id, username UNIQUE, password_hash, role CHECK(superuser|noc|viewer),
      pw_version, disabled, totp_enabled, totp_secret_enc, created_at, updated_at)
sessions(id, user_id, token_hash, created_at, last_seen_at, expires_at, ip, user_agent)
recovery_codes(id, user_id, code_hash, used_at, created_at)
login_attempts(id, ip, username, ts, ok)
audit(id, ts, actor_id, ip, action, entity, entity_id, summary, before_json, after_json, job_id, result)

settings(k PRIMARY KEY, v)                     -- server tunables, DNS options, TProxy,
                                               -- bloomfilter, ports, fail2ban, TLS, scheduler
config_revisions(id, created_at, actor_id, note, status,
                 state_json, files_json, sha256, applied_at)
    -- status: draft|applied|superseded|rolled_back
    -- state_json = full logical state; files_json = rendered output for diff/audit
drift_state(path, on_disk_sha, expected_sha, detected_at)

whitelist_entries(id, domain UNIQUE, note, created_at, updated_at)
blacklist_local(id, kind CHECK(domain|url), value UNIQUE, note, created_at)
blocklist_sources(id, url UNIQUE, enabled, sort, last_status, last_checked_at)
blocklist_runs(id, started_at, finished_at, status, source_count, domain_count, prev_count,
                build_ms, health, job_id)

clients(id, cidr, family CHECK(v4|v6), note)
lamanlabuh_ips(id, ip, family, enabled, sort)
forwarder_zones(id, name UNIQUE, upstreams_json, note)
parent_resolvers(id, addr, sort)
hosts_entries(id, ip, family, names_json, note)
inspector_favorites(id, domain, rrtype, sort)
bloomfilter_zones(id, zone UNIQUE, note, created_at) -- manual zones; auto zones are runtime
fail2ban_whitelist(id, cidr UNIQUE, note, created_at)

metrics_samples(ts, queries, allowed, blocked, cache_hits, cache_miss, recursion,
                dnssec, tcp_queries, udp_queries, resp_ms_p50, resp_ms_p95,
                resp_ms_p99, live_clients, rss, cpu_pct, load1, disk_used,
                disk_total, temp_c)
metrics_rollup(ts, interval_s, queries, allowed, blocked, cache_hits, cache_miss,
               resp_ms_p50, resp_ms_p95, live_clients, rss_avg, cpu_avg,
               disk_used, disk_total, temp_avg)

jobs(id, created_at, started_at, finished_at, type, status, actor_id, params_json,
     result_json, error)
job_logs(job_id, seq, ts, stream, line)
events(id, ts, kind, severity, title, detail_json)
import_reports(id, ts, status, summary_json, log_job_id)
```

Secrets at rest: SNMP community, TOTP secrets, and any future credentials live
in `settings`/`users` inside `/var/lib/yasuradns/yasuradns.db` (owned
`yasuradns:yasuradns`, 0600); TOTP secrets are encrypted with a key held by the
helper/yasuradns configuration, and API responses mask them. The only exception is
the one-time TOTP enrollment material shown to its owner.

## 10. HTTP API (initial release surface)

```
Auth / account / users
  POST /api/login            POST /api/logout        GET  /api/session
  POST /api/account/password GET  /api/sessions       DELETE /api/sessions/{id}
  POST /api/account/2fa/setup|verify|disable|recovery-codes
  GET/POST/PATCH/DELETE /api/users[/{id}]             (superuser; role/status/2FA)
  POST /api/users/{id}/reset-password                 (superuser)
  DELETE /api/users/{id}/sessions                     (superuser)
  GET  /api/security/lockouts
  POST /api/security/lockouts/{ip}/unlock

Overview / monitoring
  GET  /api/overview                    GET  /api/events
  GET  /api/stats                       GET  /api/stats/stream       (SSE)
  GET  /api/stats/clients               (live clients snapshot)
  GET  /api/resources                   GET  /api/metrics?range=24h
  GET  /api/requests?since=…            (live ring buffer, when query log on)
  POST /api/stats/reset

Protection
  GET/POST/PATCH/DELETE /api/whitelist[/{id}]
  POST /api/whitelist/bulk              (paste / import)
  GET/POST/PATCH/DELETE /api/blacklist[/{id}]
  POST /api/blacklist/bulk
  GET/POST/PATCH/DELETE /api/blocklist/sources[/{id}]
  POST /api/blocklist/sources/{id}/test
  POST /api/blocklist/update            → job
  GET  /api/blocklist/runs              GET /api/blocklist/runs/{id}
  GET  /api/trust/lookup?domain=…
  POST /api/trust/search                → job (streamed results, capped)

DNS
  GET/PUT /api/clients                  (bulk-friendly list)
  GET/PUT /api/lamanlabuh
  GET/POST/PATCH/DELETE /api/forwarders[/{id}]
  GET/PUT /api/resolvers
  GET/POST/PATCH/DELETE /api/hosts[/{id}]
  GET/PUT /api/options                  (incl. tproxy, bloomfilter-*, cache, dnssec, safesearch, snmp, do-ip6)
  GET/POST/PATCH/DELETE /api/bloomfilter/zones[/{id}]  (manual zones; runtime auto list read-only)
  GET  /api/bloomfilter/runtime         (auto-detected zones + status)
  POST /api/bloomfilter/zones/{zone}/remove-auto       → job/typed control op
  GET  /api/tproxy/status               (nftables + routing runtime verification)
  POST /api/inspector                   (domain, types[])
  GET/POST/DELETE /api/inspector/favorites[/{id}]

Security (superuser)
  GET  /api/security/ports              (current web/ssh, listeners)
  PUT  /api/security/web-port           → preflight/job with typed confirm
  PUT  /api/security/ssh-port           → preflight/job with typed confirm
  GET  /api/security/fail2ban/banned
  POST /api/security/fail2ban/unban
  GET/POST/DELETE /api/security/fail2ban/whitelist[/{id}]
  GET/PUT /api/security/fail2ban/ssh-jail-settings

Config lifecycle
  GET  /api/config/status               (draft rev, applied rev, drift, pending count)
  GET  /api/config/diff                 (unified diff per file)
  POST /api/config/apply                → job (restart/tproxy/typed-confirm flags)
  POST /api/config/discard
  GET  /api/config/versions             GET /api/config/versions/{id}
  POST /api/config/versions/{id}/apply  → job (rollback)

Import / migration
  GET  /api/import/scan                 (dry-run report)
  POST /api/import/apply                → job (creates draft)
  POST /api/import/migrate              → job (backup, import, optional apply; semi-auto UI)

Ops / maintenance
  GET  /api/jobs/{id}                   GET /api/jobs/{id}/stream (SSE)
  GET  /api/audit?actor=&entity=&from=&to=
  POST /api/actions/reload              → job (Unbound reload)
  POST /api/actions/restart             → job (Unbound restart)
  POST /api/maintenance/update-blocklist→ job
  POST /api/maintenance/repair-graph    → job
  POST /api/maintenance/reset           → job (typed confirmation; keeps users/network/SSH, no default password)
  POST /api/maintenance/reboot          → typed confirmation event, then reboot
```

Conventions: JSON only, UTC ISO-8601 timestamps, `{data, meta}` envelopes,
RFC 7807-style problem details, optimistic concurrency via revision numbers
(a stale draft write returns 409 with the server state). Destructive/security
operations require the typed confirmation string or explicit flag in the body
and are logged in audit; role middleware enforces superuser vs NOC vs viewer.

## 11. UI

### 11.1 Shell and navigation

Five groups, Indonesian labels, mirroring the operator's mental model rather
than the old file layout:

```
Ringkasan   Dashboard
Proteksi    Whitelist · Blacklist · Sumber Blocklist · DB Trust+
Jaringan    Clients · Lamanlabuh · Forwarder · Resolver · Hosts
Monitor     Statistik · Permintaan · Inspector · Aktivitas · Grafik*
Sistem      Opsi · Maintenance · Keamanan · Pengguna · Audit · Impor · Akun
```

`*` = long-range Grafik (later, from the metrics store). Maintenance and
Keamanan are part of the initial release. Desktop sidebar 232 px / rail 72 px;
mobile drawer + bottom nav. Sticky topbar with: resolver status pill (Unbound
up/down, version, QPS), pending-change tray, command palette trigger, theme
switch, account.

Global affordances that the PHP panel could not have:

- **Pending changes tray** — always visible when `draft != applied`; shows
  count, affected services, "Lihat diff", "Terapkan", "Buang".
- **Command palette** (`Ctrl/⌘ K`) — jump to any screen, run actions
  (apply, update blocklist, test domain), search entities.
- **Apply dialog** — plain-language summary of what will change, affected
  services (Unbound reload/restart, nftables, TProxy routing, fail2ban),
  health checks that will run, consequence warnings and typed confirmation
  where needed; then a live job log with per-step status and an automatic
  rollback notice if it fails.
- **Undo before apply** — list edits are reversible while still draft.
- **Drift banner** — appears whenever on-disk config or verified runtime
  state (nftables/TProxy/routes) no longer matches the applied version.
- **No fake actions** — any feature that cannot be generated/validated on the
  box is disabled with an explanation, never presented as a working toggle.

### 11.2 Screen notes (behaviour that matters, not decoration)

**Dashboard** — status hero (Unbound state/supervised, uptime, QPS,
blocked/s, allowed/s, cache hit ratio, p50 latency), 24 h queries-vs-blocked
chart, blocklist freshness card (count, last run, next run, health), resource
cards (CPU, RAM, disk, load, temp), service health (nftables, TProxy, fail2ban,
ports), "perubahan tertunda" card, recent events. All live numbers over SSE.

**Whitelist** — table with search and bulk paste; domain validation;
explains subtree semantics (a `local-zone` covers subdomains); conflict badge
when a domain is also in the local blacklist; export; apply through the tray.

**Blacklist** — two lists (domain, URL) with per-entry source (`manual` or
`present in Komdigi`), bulk paste, duplicate detection, removal; "Bangun &
terapkan" runs the blocklist job with a live log, counts before/after, health
result, validation/fallback details, and the previous CDB retained for
rollback.

**Sumber Blocklist** — sources table (enable, reorder, test fetch, add);
shows last status/latency/size; explains the validation rules and that a
failed fetch/swap never leaves the active list unhealthy.

**DB Trust+** — instant verdict for an exact domain: whitelist / local
blacklist / Komdigi CDB / allowed, with precedence shown as a small chain.
Keyword search runs as a capped streaming job.

**Clients** — CIDR tables (v4/v6), bulk paste, overlap detection, and a
**lockout guard**: if the operator's current source IP is not covered by the
new set, applying requires an explicit typed confirmation. Applying also
verifies `yasuradns_dns` table/sets from kernel state.

**Lamanlabuh** — sinkhole IPs (A/AAAA) with validation, "Uji" button that
queries a known blocked domain and shows the answer, default restore.

**Forwarder / Resolver** — table of zones with multiple upstreams; validation
for IP, `ip#port`, and DoT address syntax; duplicate-zone detection; upstream
reachability/latency test; clear note that a forwarder overrides recursion.

**Hosts** — ip ↔ names rows, v4/v6 tabs, duplicate-name detection, generated
`local-data` preview.

**Opsi** — SafeSearch, DNSSEC, SNMP (community masked), IPv6 (`do-ip6`),
refuse-any, optional query streaming, `extended-statistics`, cache sizes
(advanced section). Each option states whether it needs apply/reload/restart.
Adds a **TProxy** section with enable/disable, reference skip sets, status
(nftables + IPv4/IPv6 routing table 100) and validation, plus a **Bloomfilter**
section with the four options, memory warning (`bloomfilter-size` ×2), and
the zone list (manual add/remove via pipeline, auto runtime list read-only).
Bloomfilter options and TProxy transparency flags are startup-only and require
the restart confirmation.

**Statistik** — total-queries box; cache performance chart; allowed-vs-blocked
pie/donut; response-time graph (p50/p95/p99); live clients count/table; grouped
Unbound counters with deltas and sparklines, blacklist hit counter, reset with
confirmation, CSV export. Data comes from the metrics store + `stats_noreset`
SSE.

**Keamanan** — sections/tabs: Web & SSH port settings (with validate/apply/
verify/rollback and lockout guard); Fail2ban SSH jail (banned IP list, unban,
whitelist, nested settings `enabled`/`bantime`/`findtime`/`maxretry`); Login
Lockout list (locked panel IPs, failures, last attempt, remaining time,
unlock, add to whitelist). All destructive/security actions audited.

**Maintenance** — action cards for Reload, Restart Unbound, Update Blacklist,
Repair Graph (Munin), Reset, Reboot with consequence dialogs, live job logs,
typed confirmation for Reset/Reboot; Reset copy states it keeps users, network
and SSH and does not restore a default admin password.

**Permintaan** — refreshable `dump_requestlist` snapshot table (client,
domain, type, elapsed), filters and export; live clients view; an optional
streaming mode adds live rows when query logging is explicitly enabled. Both
states are explained in place.

**Inspector** — domain + record types, per-answer table, verdict badge,
turnaround, explanation chain (whitelist / CDB / local-data / forwarder /
recursion), recent checks, favorites.

**Aktivitas** — unified timeline (applies, blocklist runs, logins, config
changes, crash/restart events, maintenance, security actions, job failures)
with filters and links to diffs/logs.

**Impor** — only when legacy data is detected; per-file report, conflicts,
custom-snippet review, backup notice, then "buat draft"; shows how to run the
semi-automatic migration and the `--yes` automation option.

**Audit** — mutation log with actor/IP/time, before/after, version links,
filters, CSV export.

**Pengguna** — tidy user list with role (`superuser`/`noc`/`viewer`), 2FA
status, enabled/disabled, active sessions; create/edit, change role, reset
password, disable, revoke sessions.

**Akun** — tidy profile: change password, enable/disable TOTP 2FA with local
QR/recovery codes, active sessions (view/end).

### 11.3 Layout sketch (Whitelist, desktop)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ YasuraDNS   Unbound ● 1.26.0   143 q/s   [3 perubahan]   ⌘K   ◐   AD ▾    │
├────────────┬─────────────────────────────────────────────────────────────┤
│ Ringkasan  │ Proteksi / Whitelist                                        │
│            │ Whitelist domain            [+ Tambah] [Tempel massal] [Ekspor]
│ PROTEKSI   │ ┌─────────────────────────────────────────────────────────┐ │
│ Whitelist ◀│ │ Cari domain…                        [Semua ▾] [Terapkan]│ │
│ Blacklist  │ ├─────────────────────────────────────────────────────────┤ │
│ Sumber     │ │ ✓ komdigi.go.id        subtree · 3 subdomain  [⋯]       │ │
│ DB Trust+  │ │ ✓ contoh.ac.id         subtree               [⋯]       │ │
│            │ │ ⚠ domain.uji.id        juga ada di blacklist  [⋯]       │ │
│ JARINGAN   │ └─────────────────────────────────────────────────────────┘ │
│ MONITOR    │  Whitelist menang atas CDB Komdigi. Perubahan masuk ke      │ │
│ SISTEM     │  draft sampai Anda menekan Terapkan.                        │ │
└────────────┴─────────────────────────────────────────────────────────────┘
```

### 11.4 Design system

Reuse the M2C / Ingat.in / YasuraDNS system already documented in
`manage/manage/DESIGN.md` and `dnsmanage/DESIGN.md`:

- Light-first, green `#006D36` functional accent; dark theme remaps semantic
  tokens (not inverted colors); Light / Dark / System preference.
- Inter (headings, metrics), Space Grotesk (body/UI), JetBrains Mono (IP,
  domain, port, timestamps, logs) — all bundled locally as woff2.
- 8 px spacing base, 8 px control/card radius, 12 px modal, 44 px minimum
  touch target, visible focus rings, status never conveyed by color alone.
- Components: page header (kicker/title/description/actions), card, table
  (tonal header, mono technical columns, sticky header, bulk selection),
  form controls (label above, hint/error area, mono for technical fields),
  badges (success/warning/critical/info/neutral), dialog (consequence-first),
  toast, empty/loading/error states, job log terminal, diff viewer.
- Charts: 24 h area chart + sparklines, theme-aware tokens, no decorative
  gradients beyond the chart fill.
- `prefers-reduced-motion` disables non-essential animation.

## 12. Security

- No `shell_exec`, no shell interpolation anywhere in the new codebase.
  Privileged work is a typed helper call.
- Server-side validation is authoritative; client validation mirrors it.
- CSRF token + SameSite=Strict + Origin check on all mutations.
- Session fixation avoided (new session id on login), password change bumps
  `pw_version` and revokes other sessions.
- Optional TOTP 2FA for every account: local QR generation, recovery codes,
  password verification for enable/disable, no secret re-exposure after setup.
- Lockout per IP; login timing safety; Security screen lists locked IPs with
  audited unlock/whitelist actions.
- Role checks enforced server-side: superuser, NOC, viewer; destructive and
  security operations require superuser plus typed confirmation.
- Strict file writes (same-dir temp, fsync, rename), explicit ownership
  (`root:unbound` for generated conf, `unbound:unbound` for CDB), 0644/0640.
- Helper socket: root-owned, group `unbound`, peer UID check, shared token.
- Fail2ban SSH jail managed with validation, readback verification, and
  audited unban/whitelist/settings actions; panel lockout stays built-in.
- Web/SSH port changes: syntax test, staged apply, listening verification,
  current-session lockout guard, automatic rollback, typed confirmation.
- Unbound CDB safe swap: validate before swap, retain `.prev`, post-swap
  probe, fallback on failure, crash evidence; nftables/TProxy state verified
  from kernel, not only command exit codes.
- Audit of every mutation; secrets masked in responses (one-time TOTP
  enrollment material excepted).
- TLS terminated by nginx; HSTS optional; self-signed SAN fingerprint shown
  during install; operator cert supported.
- No CDN: bundled fonts/icons/charts so an isolated appliance renders fully.
- Backups: every apply keeps the previous managed files; the installer keeps
  a pre-cutover tarball of `/var/www/manage`, `/etc/unbound`, legacy auth DB,
  and created yasuradns config; migration script creates its own backup before
  changes and never deletes legacy files.

## 13. Deployment and migration

### 13.1 Artifacts

```
yasuradns binary (web + subcommands: helper, sampler, blocklist, migrate,
              tproxy-routes, hashpw)
dist/ embedded SPA
patches/filterdb.patch, patches/bloomfilter.patch
build-unbound.sh           (pinned source/checksum + both patches + smoke checks)
install.sh                 (Debian 12: user, dirs, cert, systemd, nginx,
                            patched Unbound install, migration support)
nginx/yasuradns.conf           (default 40443 vhost template: TLS + reverse proxy + /munin/)
systemd/yasuradns.service      (web, user yasuradns, group unbound, 127.0.0.1:8090)
systemd/yasuradns-helper.service
systemd/yasuradns-metrics.timer
systemd/yasuradns-blocklist.timer
systemd/unbound-yasuradns.conf (drop-in: Restart=always, restart policy)
systemd/yasuradns-tproxy-routing.service (oneshot route restore at boot)
/etc/fail2ban/jail.d/yasuradns.local (managed SSH jail template)
```

Retained from the current repo and production reference: `conf/sources.txt` as
the initial source seed, nftables include template, reference `tproxy.conf`
semantics, and the production `unbound.conf` baseline values for import/fresh
profiles. Do **not** retain the locked Komdigi binaries; the project builds
Unbound with `filter-database` + `bloomfilter` support and verifies both at
install/apply.

### 13.2 Install / cutover

nginx is already running on the box, so cutover is a vhost switch, not a
port takeover.

1. Install/build and verify patched Unbound; install binary, create `yasuradns`
   user (member of `unbound`), dirs `/var/lib/yasuradns`, `/run/yasuradns`; install
   helper token and helper/web units; install Unbound supervision drop-in;
   ensure `nftables.service` is enabled and applied/verified.
2. Upgrade `/etc/nginx/ssl/yasuradns.crt` in place with a SAN certificate
   (hostname + all local IPs); keep the key; print the SHA-256 fingerprint.
3. Install `yasuradns-helper` + `yasuradns` (bound to `127.0.0.1:8090`), install
   metrics/blocklist timers, TProxy routing unit (enabled only when TProxy is
   applied), and fail2ban template.
4. Add a temporary nginx server block on **`:40444`** (same cert) proxying to
   `127.0.0.1:8090`. The legacy panel keeps serving `:40443` untouched.
5. First-run wizard on `:40444`: set superuser password (optionally 2FA) →
   import scan/migration report → review conflicts/custom snippet → backup →
   create draft → apply (with health checks). Legacy config untouched.
   `yasuradns migrate --yes` is available for automated migration with the same
   backup/rollback semantics.
6. Cutover in a short maintenance window: point the `:40443` vhost's `location
   /` at `127.0.0.1:8090` (keep the `/munin/` block), `nginx -t && systemctl
   reload nginx`, remove the `:40444` block. Verify TLS, login, apply, TProxy
   route/nft status, probes, and Unbound supervision. Disable legacy timers
   (`update-blocklist.timer`, `trustng-metrics.timer`) and stop
   `php8.2-fpm`. Legacy Munin is retained temporarily for Repair Graph.
7. Rollback path: restore the original vhost from the pre-cutover backup,
   re-enable legacy timers/PHP-FPM, stop yasuradns. `/var/www/manage`, the legacy
   auth DB, and the `/etc/unbound` snapshot are never deleted.

### 13.3 Updates

Single binary replacement + `systemctl restart yasuradns yasuradns-helper`; SQLite
migrations run on start (forward-only, with a pre-migration automatic backup).
Patched Unbound updates are built/verified by `build-unbound.sh` and installed
only after `unbound-checkconf` and directive-support smoke tests pass; keep the
previous binary for rollback.

## 14. Phases

**Initial release (YasuraDNS v2.0, this design):** everything in §8–§13:
apply pipeline, importer + migration script (`--yes`), users/roles/2FA/audit,
security (fail2ban SSH, lockout list, web/SSH ports), maintenance (reload,
restart, update blocklist, repair graph, safe reset, reboot), TProxy with
persistent routing, patched Unbound build + supervision + bloomfilter options
and zone list, statistics (total queries, cache performance, allowed/blocked,
response time, live clients), live requests, inspector, and all
DNS/protection screens.

**Later / not required now:** network/IP/IPv6 interface + loopback-alias
settings, long-range separate Grafik screen, temperature screen. These are
explicitly not blockers for the initial release.

**Not planned here:** fleet management (UNORA), authoritative zones,
multi-tenant.

## 15. Testing and verification

- Unit: renderer golden files (including a full parity fixture reproducing the
  production `unbound.conf` semantics, TProxy skip sets, bloomfilter options,
  fail2ban drop-in, client sets), diff engine, CDB writer/reader round-trip
  and validation, validators (IP/CIDR/domain/URL/upstream/ports), blocklist
  validation rules, bloomfilter zone rendering, importer against a fixture
  copy of `manage/manage` and production config fixtures, auth/session/2FA
  (TOTP vectors, recovery codes), audit serialization, roles.
- Integration: apply pipeline in a temporary root with fake
  `unbound-checkconf`/`unbound-control`/`nft`/`ip`/`fail2ban-client`
  (success, checkconf failure, reload/restart failure → auto-rollback),
  CDB swap failure/fallback, TProxy apply/verify/cleanup, nftables element
  rendering and kernel-state verification, fail2ban settings/unban, port
  change rollback/lockout guard, drift detection, supervisor drop-in parsing.
- Engine tests: `build-unbound.sh` smoke verifies `filter-database`,
  `bloomfilter-*`, `unbound-checkconf` and hot CDB remap against the pinned
  patch build.
- E2E (Playwright): login (incl. 2FA), first-run import review/migration,
  whitelist bulk add → diff → apply job → applied state, blocklist update
  failure/rollback path, inspector classification, lockout guard, TProxy and
  bloomfilter option flows, security screen (lockout list, fail2ban, port
  change form validation), maintenance reset/reboot confirmations, stats
  charts/live clients.
- On-box smoke checklist: apply safe change, apply bad change and observe
  rollback, blocklist update + validation + health + fallback, whitelist beats
  CDB, nftables ACL still hides resolver and kernel verification catches
  failure, TProxy answers a redirected query and skips local destinations,
  bloomfilter options restart+health, Unbound kill → auto-restart + event,
  fail2ban unban/whitelist/jail time, web/SSH port change with verification and
  rollback, maintenance reset keeps users/network/SSH and does not reset admin
  password, reboot separate, SSE stats/live clients, audit rows, migration
  backup + `--yes` + rollback.

## 16. Left to the builder (settled during planning)

- Exact Go CDB writer implementation and reading semantics for
  `filter-database`; validate against the patched Unbound build.
- Port the `hdais/unbound-bloomfilter` patch onto pinned Unbound 1.26, verify
  build reproducibility, and validate the `local-zone ... bloomfilter` /
  runtime zone-control syntax chosen for the manual zone list.
- Verify the reload-safe vs startup-only bucket for every exposed option
  (including bloomfilter and TProxy transparency flags) against the pinned
  build, and encode it next to the option definition.
- SafeSearch RPZ zone syntax against the patched build, and its bundled
  template.
- `unbound-checkconf` staging behaviour with absolute include paths; if root
  substitution is insufficient, validate by copying the full tree.
- Exact `nft`/`ip rule`/`ip route` invocation and ownership/adoption strategy
  for TProxy table 100 (including persistence unit lifecycle) validated on
  Debian 12.
- Exact fail2ban config rendering/readback commands for SSH jail and whitelist.
- Exact nginx/sshd port-change validation, reload, listener verification, and
  rollback commands on Debian 12.
- The precise set of `unbound.conf` directives exposed in Settings vs the
  custom snippet, derived from production and `conf/unbound.conf`.
- `dump_requestlist` line parsing details, live-client availability, and
  optional log-stream format; response-time percentile availability from
  `extended-statistics`.
- nginx vhost details (SSE buffering off, proxy timeouts, forwarded-header
  trust restricted to loopback, CSP) verified against the installed nginx.
- Whether the helper uses HTTP-over-UDS or a length-prefixed JSON protocol.
- TOTP encryption-at-rest key management between yasuradns and helper.
- Final product naming (repo/binary `yasuradns` is a working name; brand stays
  YasuraDNS).

## 17. Decisions made with the human partner

1. **Compatibility model:** clean slate + one-time import. The panel owns
   state; existing boxes are migrated once; no legacy file contract.
2. **Initial scope:** all legacy features are in the initial build, including
   maintenance, security, TProxy, bloomfilter, statistics, and migration.
   Network/IP/IPv6/interface/alias settings are not required now. Munin is
   retained temporarily only for Repair Graph.
3. **Stack:** single Go binary + embedded React/TS SPA; appliance-friendly, no
   PHP/Node at runtime, SQLite source of truth, typed root helper.
4. **UI language:** Indonesian, same as today; product brand YasuraDNS.
5. **Activation policy:** reload when reload-safe; startup-only changes name
   the reason, require explicit confirmation that Unbound restarts (DNS pause
   ~2–5 s), run inside the job, health-check, and auto-rollback on failure.
6. **Serving:** nginx stays the TLS front end, default port `40443`
   configurable from Security; Go binds loopback `127.0.0.1:8090`.
7. **Reliability:** helper owns privilege; nftables enabled and kernel-verified
   (yasuradns_dns table/sets, operator IP + loopback allowed); Unbound supervised
   with `Restart=always`, crash evidence/events, CDB validate-before-swap,
   `.prev` fallback, post-swap health check; failures never look successful.
8. **TProxy:** must work with Unbound transparent flags and `/etc/tproxy.conf`
   equivalent to the Komdigi reference; helper owns/persists policy routing
   table 100 for IPv4 and IPv6, validates with `nft -c`/Unbound, verifies and
   cleans up.
9. **Engine:** build our own Unbound 1.26 with `filter-database` +
   `bloomfilter` patches (vendor binary locked); expose the four bloomfilter
   options and zone list as a web option (with memory warning).
10. **Core DNS features:** manual whitelist domains, manual blacklist
    domains+URLs, forwarder zones remain mandatory and go through the pipeline.
11. **Maintenance:** all six actions (reload, restart Unbound, update
    blacklist, repair graph/Munin, reset, reboot) with consequence dialogs and
    typed confirmation. Reset only resets panel/DNS config to defaults; keeps
    users/network/SSH and never restores default admin password. Reboot is
    separate.
12. **Security:** fail2ban SSH jail manage banned list/unban/whitelist and
    `enabled`/`bantime`/`findtime`/`maxretry` via hierarchical menu; web and
    SSH ports changeable with validation, test, restart/reload, listening
    verification, lockout guard and rollback; panel login lockout list shows
    locked IPs with unlock/add-to-whitelist.
13. **Users/roles/2FA:** tidy user list with superuser, NOC, viewer roles;
    tidy profile; optional TOTP 2FA with local QR and recovery codes; NOC gets
    daily DNS ops + routine maintenance but no users/security/import/rollback/
    reset/reboot.
14. **Statistics:** tidy stats with total queries box, cache-performance chart,
    allowed-vs-blocked pie/donut, response-time graph, live clients, other
    useful Unbound metrics; enable `extended-statistics` as managed setting.
15. **Migration:** legacy importer + full migration script: default
    semi-automatic with report/confirm, `--yes` for full automation; backup and
    rollback; legacy files never deleted; seed live config values including
    bloomfilter and production cache profile.
16. **Ports/network scope:** web port default `40443` and SSH default `22` are
    configurable; network/IP/IPv6/interface/alias settings screen is not
    included now.
17. **Production baseline:** fresh-install template uses production cache
    values but sizes/checks memory; legacy parameter names (`ssl.port` etc.)
    are used only during import mapping; UI and API use `web_port`/`ssh_port`.
