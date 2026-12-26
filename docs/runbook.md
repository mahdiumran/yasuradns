# TRUST-NG Control Plane (dnsku) — Runbook

This runbook covers installation, cutover and rollback for the TRUST-NG v2
control plane on Debian 12. The legacy PHP panel in `/var/www/manage` is **not
deleted or modified** by this project.

## Components

| Unit | User | Purpose |
|---|---|---|
| `dnsku-helper.service` | root | Privileged typed-operation helper on `/run/dnsku/helper.sock` |
| `dnsku.service` | `dnsku:unbound` | Web API + embedded SPA on `127.0.0.1:8090` |
| nginx vhost `/etc/nginx/sites-available/dnsku` | — | TLS front end on `:40443` (default) |
| nginx vhost `/etc/nginx/sites-available/dnsku-staging` | — | Staging listener on `:40444`, not enabled by default |

Paths: DB `/var/lib/dnsku/dnsku.db`; helper socket `/run/dnsku/helper.sock`;
staging `/var/lib/dnsku/staging`; versions `/var/lib/dnsku/versions`; Unbound
`/etc/unbound`; CDB `/etc/unbound/db/blacklist.db` with
`/etc/unbound/db/blacklist.db.prev`.

## Build and install

```sh
make build          # produces bin/dnsku (embedded SPA)
sudo ./install.sh   # idempotent
```

`install.sh` creates the `dnsku` user (group `unbound`), data directories, a
random helper token at `/etc/dnsku/helper.token` (0640 `root:unbound`) copied
to `/run/dnsku/helper.token`, installs the binary to `/usr/local/sbin/dnsku`,
installs and enables both systemd units, and places the nginx templates in
`/etc/nginx/sites-available/`.

TLS certificate: if `/etc/nginx/ssl/trustng.crt` is missing or lacks a SAN
extension, the existing files are backed up with a UTC timestamp and a
self-signed SAN certificate is generated for the hostname and all global local
IP addresses. An existing certificate that already has SANs is kept. The
SHA-256 fingerprint of the active certificate is printed at the end of
installation.

The cutover vhost is **not enabled** by `install.sh`.

## Cutover

1. Verify the services:

   ```sh
   systemctl status dnsku-helper.service dnsku.service
   curl -fsS http://127.0.0.1:8090/login >/dev/null
   ```

2. Verify nginx configuration:

   ```sh
   sudo nginx -t
   ```

3. (Optional staging) Enable `dnsku-staging` on `:40444`, reload nginx, and
   test `https://<host>:40444/`. Remove the link afterwards.

4. Enable the cutover vhost on `:40443`, reload nginx, and disable legacy PHP
   (`php8.2-fpm`) only after confirming the new panel works. Do not delete
   `/var/www/manage` or legacy configuration files. The legacy `/munin/` block
   in `nginx/dnsku.conf` remains available (commented) for the Repair Graph
   maintenance action.

   ```sh
   sudo ln -sf /etc/nginx/sites-available/dnsku /etc/nginx/sites-enabled/dnsku
   sudo nginx -t && sudo systemctl reload nginx
   ```

5. Log in at `https://<host>:40443/` with the seeded administrator and change
   the password immediately. First apply of a fresh install seeds baseline
   cache/bloomfilter values and Lamanlabuh defaults.

## Helper token rotation

The web process reads `/run/dnsku/helper.token`; the helper verifies it along
with the peer UID. To rotate, replace `/etc/dnsku/helper.token` and restart
`dnsku-helper.service` then `dnsku.service`. The helper unit copies the
persistent token into the runtime directory on each start.

## Rollback

- **Configuration rollback:** use *Riwayat konfigurasi* in the UI to re-apply a
  previous revision, or replay an apply rollback through the helper-backed
  apply pipeline. Failed applies restore snapshots and record the job as
  `Gagal (dikembalikan)`.
- **Cutover rollback:** remove the `/etc/nginx/sites-enabled/dnsku` symlink,
  re-enable the legacy nginx site and PHP-FPM, and run `sudo nginx -t &&
  sudo systemctl reload nginx`. The legacy webroot was not touched.
- **Service rollback:** stop and disable `dnsku.service` and
  `dnsku-helper.service`; `/var/lib/dnsku/dnsku.db` and versions remain for
  inspection. Restore `/etc/unbound` from `/var/lib/dnsku/versions` or backup
  if managed files were already applied.

## Blocklist CDB operations, retention and fallback

Blocklist state is split across:

| Path | Purpose |
|---|---|
| `/var/lib/dnsku/blocklist/source.norm` | Normalized snapshot of the last successful upstream fetch |
| `/var/lib/dnsku/staging/blocklist/` | Staged `blacklist.db.new`, `trust.txt` and `trust.count` before swap |
| `/etc/unbound/db/blacklist.db` | Active CDB consumed by Unbound `filter-database` |
| `/etc/unbound/db/blacklist.db.prev` | Previous active CDB retained for rollback (one generation by default) |
| `/etc/unbound/db/trust.txt` | Sorted trusted-domain list exported by the build |
| `/etc/unbound/db/trust.count` | Domain count matching the active build |

**Normal update flow.** *Bangun & terapkan* (or `POST /api/blocklist/update`)
runs the typed `blocklist.update` operation. A full fetch checks allowlisted
HTTPS sources, normalizes entries and writes `source.norm`; a local-only
rebuild (`{"fetch": false}`) reuses the cached `source.norm` plus the current
manual blacklist without refetching. The pipeline validates the merged list
before building: at least 1,000 domains, at least 100,000 bytes, no HTML/error
page, and no shrink greater than 20% versus the previous active count. A
staged CDB is built and validated first, then swapped atomically with
`blacklist.db.prev`; a post-swap health probe must pass, otherwise the previous
CDB is restored automatically and the active list stays unchanged. Validation
or swap failures are recorded as critical `blocklist_update_failed` events and
failed audit rows/jobs; they never report success.

**Disk usage.** Upstream Komdigi lists can produce CDBs hundreds of megabytes
in size. The active `blacklist.db`, retained `blacklist.db.prev` and a staged
build can coexist during an update, so check free space before a manual build:

```sh
ls -lh /etc/unbound/db/blacklist.db* /var/lib/dnsku/staging/blocklist/ 2>/dev/null
df -h /etc/unbound /var/lib/dnsku
```

Only one previous CDB is retained by default; no automatic pruning beyond
that generation should be performed while a rollback may still be needed.

**Verifying jobs and failures.** Recent run metadata is persisted in
`blocklist_runs` and each job streams its stages (`fetch`, `normalize`,
`merge`, `validate`, `build`, `stage-validate`, `trust`, `swap`) in the job
log. Inspect recent failures and evidence:

```sh
sudo sqlite3 /var/lib/dnsku/dnsku.db \
  "select id,status,health,source_count,domain_count,prev_count,build_ms,started_at,finished_at from blocklist_runs order by id desc limit 10;"
sudo sqlite3 /var/lib/dnsku/dnsku.db \
  "select ts,kind,severity,title,detail_json from events where kind like 'blocklist%' order by id desc limit 10;"
```

**Manual fallback/rollback.** If a swap probe fails the helper restores
`blacklist.db` from `.prev` automatically. If you must roll back manually
while the helper is unavailable, keep both files intact and restore the
previous active database atomically, then reload Unbound:

```sh
sudo sha256sum /etc/unbound/db/blacklist.db /etc/unbound/db/blacklist.db.prev
sudo install -m 0644 -o unbound -g unbound /etc/unbound/db/blacklist.db.prev /etc/unbound/db/blacklist.db.new
sudo mv -f /etc/unbound/db/blacklist.db.new /etc/unbound/db/blacklist.db
sudo -u unbound /usr/local/sbin/unbound-control reload
```

After rollback, rebuild trust metadata by rerunning a cached update job so
`trust.txt` and `trust.count` match the restored CDB. Do not delete
`blacklist.db.prev` until the restored build has been confirmed healthy.

## Diagnostics

```sh
journalctl -u dnsku-helper.service -u dnsku.service -f
sudo sqlite3 /var/lib/dnsku/dnsku.db 'select id,status,created_at from jobs order by id desc limit 10;'
sudo sqlite3 /var/lib/dnsku/dnsku.db 'select ts,actor_username,action,result,summary from audit_log order by id desc limit 20;'
```

Helper socket protocol: one JSON frame per line over
`/run/dnsku/helper.sock`, closed `op` enum, token + peer UID checks, streaming
`step`/`log`/`result`/`error` frames. No shell command strings are accepted.

## Unbound engine build, supervision and crash evidence

TRUST-NG never copies or depends on a locked vendor Unbound binary. The engine
is built from pinned upstream source plus `patches/filterdb.patch` and
`patches/bloomfilter.patch`, then verified for both `filter-database` and all
four `bloomfilter-*` directives.

### Pinned source and reproducible build

`engine/unbound-version.env` pins `UNBOUND_VERSION=1.26.0`, the upstream URL
and the SHA-256 checksum, and names both patch files. To update the pin, change
the version/URL/SHA-256 after inspecting the upstream release, refresh both
patches against a clean extracted tree (`patch -p1 --dry-run` must pass), and
re-run the build smoke test.

Build prerequisites on Debian 12: `build-essential`, `libevent-dev`,
`libssl-dev`, `curl`, `patch`, `tar`, `ca-certificates`. The release tarball
already contains generated parser/lexer sources; both patches update them.

```sh
./build-unbound.sh --work /tmp/opencode/unbound-build --out /tmp/unbound-out
./scripts/unbound/verify-engine.sh /tmp/unbound-out
sudo ./build-unbound.sh --install
```

`build-unbound.sh` downloads with `curl -fsSL` to a file (never piping a
remote script to a shell), verifies SHA-256 with `sha256sum -c`, extracts to a
temporary directory, applies both patches, configures and builds Unbound, runs
`unbound-checkconf` smoke checks for `filter-database:` and the four
`bloomfilter-*` directives, copies the built binaries to `--out`, and only then
may install. With `--install` it backs up existing `/usr/local/sbin/unbound*`
to `/usr/local/lib/dnsku/unbound.prev/`, atomically replaces `unbound`,
`unbound-checkconf` and `unbound-control`, and verifies the installed prefix
again. A failed build or verification never overwrites the installed binaries.

`install.sh` verifies an already-installed patched engine first; if missing or
unsupported it invokes `build-unbound.sh --install` and dies if verification
still fails.

### Supervision drop-in

`systemd/unbound-dnsku.conf` is installed as
`/etc/systemd/system/unbound.service.d/10-dnsku.conf`:

- `Restart=always`, `RestartSec=2`
- `StartLimitIntervalSec=60`, `StartLimitBurst=5`

A killed Unbound is restarted automatically; a crash loop stops after five
attempts in 60 seconds instead of hiding forever. Check effective properties:

```sh
systemctl show unbound.service \
  -p ActiveState -p SubState -p UnitFileState -p Restart -p RestartUSec \
  -p StartLimitIntervalUSec -p StartLimitBurst
systemctl is-enabled unbound.service
```

The helper runs the same typed `systemctl show` check after apply/reload/restart
and via `engine.supervision_check` / `engine.status`; apply fails and rolls back
if Unbound is inactive or the unit is not enabled/supervised.

### Crash evidence and events

When activation/restart fails or a crash/restart is recorded, the helper
collects: service state, bounded recent journal lines (`journalctl -u unbound`,
at most 50 lines), coredump availability under `/var/lib/systemd/coredump`,
latest applied revision id, active job id, SHA-256 of
`/etc/unbound/db/blacklist.db` and `.prev`, and whether a CDB swap was in
progress. The evidence is written to the `events` table with kind
`unbound_crash` and a title stating `Unbound crash/restart terdeteksi`;
severity is `critical` when the service is not active or a swap was active,
otherwise `warning`. The bounded payload survives an empty/unavailable journal.

Inspect evidence:

```sh
sudo sqlite3 /var/lib/dnsku/dnsku.db \
  "select ts,severity,title,detail_json from events where kind='unbound_crash' order by id desc limit 5;"
sudo journalctl -u unbound -n 50 --no-pager
```

Typed helper operations supplied in M2: `engine.support_check`,
`engine.supervision_check`, `engine.status`, `engine.record_crash`, and
`engine.update`. Unsupported binaries are rejected with `engine_unsupported`
before any apply write; apply also performs the support preflight before
staging/production writes.

### Engine update and previous-binary rollback

`engine.update` (typed payload `{"candidate_dir":"/path/to/out"}`) validates a
candidate directory containing executable `unbound`, `unbound-checkconf` and
`unbound-control` with the same checkconf probes before touching the installed
set. On success it backs up current binaries to
`/usr/local/lib/dnsku/unbound.prev/`, installs atomically with fsync, restarts
`unbound` via `/usr/bin/systemctl restart unbound`, then checks the installed
binaries and supervision. If installation verification, restart, or health
check fails it restores the previous binaries, restarts Unbound again and
reports `rolled_back: true`; the operation also records `engine_update` event
and audit rows.

Manual rollback (if the helper is unavailable):

```sh
sudo systemctl stop unbound
sudo install -m 0755 /usr/local/lib/dnsku/unbound.prev/unbound /usr/local/sbin/unbound
sudo install -m 0755 /usr/local/lib/dnsku/unbound.prev/unbound-checkconf /usr/local/sbin/unbound-checkconf
sudo install -m 0755 /usr/local/lib/dnsku/unbound.prev/unbound-control /usr/local/sbin/unbound-control
sudo systemctl start unbound
sudo /root/opencode/dnsku/scripts/unbound/verify-engine.sh /usr/local
```
