#!/usr/bin/env bash
# On-box smoke check for YasuraDNS v2. Read-only: it only inspects
# services, files and DNS answers and never restarts, writes or deletes.
# Steps that change state (reboot, kill Unbound, port change, rollback) are
# printed as a manual checklist at the end (spec §15).
# Usage: sudo scripts/smoke/onbox.sh [--web-port PORT]
set -uo pipefail

web_port=40443
if [ "${1:-}" = "--web-port" ]; then
  web_port="${2:?port wajib diisi}"
fi

fails=0
ok() { printf 'ok    %s\n' "$*"; }
bad() { printf 'GAGAL %s\n' "$*"; fails=$((fails + 1)); }
check() { # check "label" cmd...
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "${label}"; else bad "${label}"; fi
}

echo "== Layanan"
for unit in yasuradns.service yasuradns-helper.service unbound.service nginx.service nftables.service yasuradns-metrics.timer; do
  check "${unit} aktif" systemctl is-active --quiet "${unit}"
done

echo "== Panel"
check "API lokal /run/yasuradns-web/web.sock" curl -fsS --max-time 5 --unix-socket /run/yasuradns-web/web.sock http://yasuradns/api/health
check "vhost nginx :${web_port}/api/health" curl -fsSk --max-time 5 "https://127.0.0.1:${web_port}/api/health"
check "socket helper ada" test -S /run/yasuradns/helper.sock

echo "== Unbound"
check "unbound-checkconf lolos" unbound-checkconf /etc/unbound/unbound.conf
check "config memakai filter-database (engine terpatch)" grep -q "filter-database" /etc/unbound/unbound.conf
check "resolusi example.com via 127.0.0.1" bash -c 'dig +time=3 +tries=1 @127.0.0.1 example.com A | grep -q "status: NOERROR"'
check "CDB blocklist ada dan tidak kosong" test -s /etc/unbound/db/blacklist.db

echo "== nftables"
check "pembatasan klien DNS (inet yasuradns_dns) termuat" nft list table inet yasuradns_dns

echo "== Legacy dipertahankan (tidak boleh terhapus)"
if [ -e /var/www/manage ] || [ -e /var/lib/trustng-auth ] || [ -e /etc/nginx/sites-available/trustng ]; then
  for p in /var/www/manage /var/lib/trustng-auth/auth.db; do
    check "${p} masih ada" test -e "${p}"
  done
  check "yasuradns migrate --dry-run berjalan" yasuradns migrate --dry-run
else
  ok "server baru, tidak ada panel lama"
fi

cat <<'EOF'

== Checklist manual (mengubah state; jalankan di jendela maintenance)
[ ] Apply aman + rollback: ubah draft kecil, terapkan, lalu rollback dari Riwayat.
[ ] CDB: update blocklist, cek validasi/anti-shrink, swap, dan fallback ke .prev.
[ ] TProxy: query klien diarahkan, skip set berlaku, rute tabel 100 v4/v6 bertahan setelah reboot.
[ ] Bloomfilter: restart Unbound, cek health dan opsi bloomfilter aktif.
[ ] Supervisi: kill -9 unbound, pastikan restart otomatis dan event tercatat.
[ ] Fail2ban: unban, whitelist, simpan pengaturan jail.
[ ] Port web/SSH: ubah, verifikasi, dan rollback otomatis bila gagal.
[ ] Reset: cakupan reset benar, password admin tetap.
[ ] Reboot hanya lewat konfirmasi terpisah.
[ ] 2FA dan matriks peran (superuser/noc/viewer).
[ ] Statistik, SSE, dan klien live tampil.
[ ] Migrasi: backup dibuat, --yes tetap backup dulu, rollback sesuai petunjuk.
EOF

if [ "${fails}" -gt 0 ]; then
  echo "${fails} cek gagal"
  exit 1
fi
echo "semua cek otomatis lolos"
