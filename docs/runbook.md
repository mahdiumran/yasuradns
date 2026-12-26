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

## Diagnostics

```sh
journalctl -u dnsku-helper.service -u dnsku.service -f
sudo sqlite3 /var/lib/dnsku/dnsku.db 'select id,status,created_at from jobs order by id desc limit 10;'
sudo sqlite3 /var/lib/dnsku/dnsku.db 'select ts,actor_username,action,result,summary from audit_log order by id desc limit 20;'
```

Helper socket protocol: one JSON frame per line over
`/run/dnsku/helper.sock`, closed `op` enum, token + peer UID checks, streaming
`step`/`log`/`result`/`error` frames. No shell command strings are accepted.
