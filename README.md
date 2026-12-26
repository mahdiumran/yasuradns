<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/logo-dark.png">
    <img src="img/logo.png" alt="YasuraDNS" width="420">
  </picture>
</h1>

<p align="center"><b>Jaringan yang aman, hati yang tenteram.</b></p>

YasuraDNS adalah panel web untuk mengelola server DNS
[Unbound](https://nlnetlabs.nl/projects/unbound/) dengan pemfilteran domain, dipasang
langsung di satu VPS Debian 12. Nama teknisnya `dnsku` (binary, layanan systemd, dan
folder data).

## Filosofi

Nama **Yasura** diambil dari ***yasuragi*** (安らぎ), kata Jepang yang berarti
ketenteraman hati: rasa tenang karena tahu semuanya baik-baik saja.

DNS bekerja diam-diam di balik setiap halaman yang dibuka. Saat berjalan baik, tidak ada
yang menyadarinya; saat bermasalah, seluruh jaringan terasa mati. YasuraDNS dibuat agar
pengelola jaringan tidak perlu terus mencemaskannya. Ketenteraman itu bertumpu pada
tiga hal:

- **Inti yang tepercaya.** Unbound menjawab setiap query. Panel hanya mengatur, jadi DNS
  tetap melayani walaupun panel sedang mati.
- **Keamanan sejak awal.** Domain berbahaya disaring, hanya klien terdaftar yang
  dilayani, dan panel web tidak berjalan sebagai root.
- **Stabil saat berubah.** Setiap perubahan divalidasi sebelum dipakai. Bila gagal,
  konfigurasi sebelumnya kembali dengan sendirinya.

Perisai pada logo menggantikan huruf **D**: perlindungan yang menyatu dengan DNS itu
sendiri.

## Fitur

- **Pemfilteran:** blocklist dari URL sumber, blacklist dan whitelist lokal,
  SafeSearch, halaman Lamanlabuh, dan pengecekan domain (Trust DB dan Inspector).
- **DNS:** forwarder, parent resolver, hosts, DNSSEC, cache, bloomfilter, zona root
  lokal, dan TProxy.
- **Akses:** hanya CIDR klien terdaftar yang dilayani (nftables); peran superuser,
  NOC, dan viewer; 2FA TOTP; fail2ban untuk SSH.
- **Perubahan aman:** semua suntingan masuk draft, bisa ditinjau, divalidasi, lalu
  diterapkan. Bila gagal, konfigurasi sebelumnya dikembalikan otomatis.
- **Pemantauan:** grafik query, CPU, dan memori, permintaan live, serta log audit.

## Instalasi cepat

Butuh Debian 12 dan akses root. Installer memasang semua dependensi dan membangun
Unbound yang sudah di-patch tanpa pertanyaan (sekitar 3 menit pada uji kami).

1. **Ambil paket.** Dari paket rilis (linux-amd64):

   ```sh
   tar -xzf dnsku-vX.Y.Z-linux-amd64.tar.gz && cd dnsku
   ```

   Atau dari source (lihat [Build dan tes](#build-dan-tes)): `make build` di folder repo.

2. **Pasang, lalu buat superuser** (kata sandi minimal 12 karakter):

   ```sh
   sudo ./install.sh
   sudo -u dnsku dnsku admin set-password --username admin
   ```

3. **Aktifkan panel di nginx.** Langkah ini sengaja manual agar panel lama yang masih
   berjalan tidak tertimpa. Bila ada panel lama, ikuti bagian Cutover di
   [runbook](docs/runbook.md#cutover).

   ```sh
   sudo ln -s /etc/nginx/sites-available/dnsku /etc/nginx/sites-enabled/dnsku
   sudo nginx -t && sudo systemctl reload nginx
   ```

4. **Buka `https://<ip-server>:40443/`.** Sertifikat bawaan self-signed, jadi browser
   menampilkan peringatan; cocokkan dengan fingerprint yang dicetak installer.

5. **Isi Clients, Lamanlabuh, dan Sumber Blocklist, lalu Terapkan.** Ketiganya kosong
   pada instalasi baru. Selama **Clients** kosong, setelah penerapan pertama hanya
   server itu sendiri yang dilayani DNS.

## Dokumentasi

| Dokumen | Isi |
|---|---|
| [`docs/panduan.md`](docs/panduan.md) | Panduan pemakaian harian; juga tampil di panel (menu **Dokumentasi**) |
| [`docs/runbook.md`](docs/runbook.md) | Instalasi rinci, migrasi panel lama, pembaruan, rollback, dan diagnostik |
| [`docs/superpowers/`](docs/superpowers/) | Spesifikasi desain dan rencana pengembangan |

## Struktur repositori

- `cmd/dnsku` — CLI (`serve`, `helper`, `sampler`, `migrate`, `update`, `admin`,
  `hashpw`, `version`).
- `internal/` — API, autentikasi, state/render/diff/apply konfigurasi, protokol
  helper, jobs/SSE, audit, UI web tertanam, dan `internal/engine` (pemeriksaan
  dukungan Unbound, verifikasi supervisi, bukti crash, update binary
  terverifikasi).
- `web/` — SPA React 19 + Vite + Tailwind (UI berbahasa Indonesia, font/aset
  dibundel).
- `systemd/`, `nginx/`, `install.sh` — artefak deployment Debian 12, termasuk
  `systemd/unbound-dnsku.conf` (drop-in supervisi Unbound).
- `engine/unbound-version.env`, `patches/`, `build-unbound.sh`,
  `scripts/unbound/verify-engine.sh` — checksum source Unbound 1.26 yang
  di-pin, patch filter-database + bloomfilter YasuraDNS, build yang dapat
  direproduksi, dan verifikasi direktif.

## Build dan tes

Kebutuhan: Go 1.26, dan Node 20+ bila mengubah frontend. Makefile mencari Go di
`/usr/local/go1.26/bin/go`; bila lokasinya berbeda pakai `make GO=$(which go) build`.
Hasil build frontend sudah ada di `internal/webui/dist`, jadi `make web` hanya perlu
setelah mengubah `web/`; `make build` tidak membangunnya ulang.

```sh
(cd web && npm ci)  # sekali, sebelum make web
make web            # npm run build, hasilnya ke internal/webui/dist
make build          # bin/dnsku
make vet
make test           # go test ./...

cd web
npm test
npm run e2e         # Playwright terhadap server dev

cd ..
bash -n install.sh build-unbound.sh scripts/unbound/verify-engine.sh
./build-unbound.sh --work /tmp/dnsku-unbound-build
./scripts/unbound/verify-engine.sh /tmp/dnsku-unbound-build/out
```

`make build` mengompilasi `bin/dnsku` dengan SPA tertanam; `make test` dan
`make vet` membungkus perintah Go.

## Mode pengembangan

```sh
make build
./bin/dnsku serve --dev --root /tmp/dnsku-dev --listen 127.0.0.1:8090
```

Mode dev menyimpan DB SQLite di bawah `--root`, membuat akun `admin` dengan
kata sandi `admin` (atau nilai `DNSKU_DEV_ADMIN_PASSWORD` bila diset), memakai
lingkungan penerapan simulasi dengan takeover diizinkan, dan menyajikan SPA
tertanam. Server dev SPA mem-proxy `/api` ke `http://127.0.0.1:8090`.

## Pengguna, 2FA, dan maintenance

Peran: `superuser` (semua hal), `noc` (suntingan DNS dan maintenance rutin),
`viewer` (hanya-baca). Superuser mengelola pengguna, 2FA TOTP (per akun, dengan
kode pemulihan sekali pakai), daftar lockout, jail SSH fail2ban, dan perubahan
port web/SSH yang dijaga (frasa konfirmasi `UBAH PORT`) di **Keamanan**.
**Maintenance** menyediakan reload/restart/update blacklist, hapus log dan statistik (`HAPUS`),
reset (`RESET`), dan reboot (`REBOOT`), serta tempat meninjau dan menerapkan
perubahan konfigurasi. Secret TOTP dienkripsi dengan `secret.key` di sebelah
database — cadangkan file ini. Detail: [`docs/runbook.md`](docs/runbook.md).

## Pemantauan

**Dashboard**, **Statistik**, **Permintaan**, dan **Aktivitas** menampilkan
metrik resolver live dan historis (sampler per menit, grafik yang dibundel,
serta label "tidak tersedia" yang eksplisit bila Unbound tidak dapat dibaca).
Log query DNS (Opsi → *Log query DNS*) nonaktif secara bawaan; bila diaktifkan,
memakan satu penulisan disk per query dan file lognya dibatasi 32 MiB. Lihat bagian M6 di [`docs/runbook.md`](docs/runbook.md).

## Model keamanan

- Helper adalah satu-satunya komponen root; pemanggil diautentikasi lewat UID
  peer socket (root atau user `dnsku`) dan token bersama (0640
  `root:dnsku-helper`; grup ini hanya berisi `dnsku`). Operasi berupa enum
  tertutup; tidak ada interpolasi shell.
- Proses web berjalan sebagai `dnsku:unbound`, hanya mendengarkan di Unix
  socket, dan mengandalkan nginx untuk TLS. Sesi disimpan dalam bentuk hash; setiap
  perubahan memerlukan token CSRF; lockout login diberlakukan.
- Helper menentukan sendiri file yang ditulis root dan menolak path, binary, atau
  isi `panel-custom.conf` titipan proses web.
- Pipeline penerapan: render ke staging → validasi → diff → snapshot → tulis
  atomik → aktivasi (reload atau restart yang dikonfirmasi) → verifikasi →
  versi/rollback bila gagal. Penerapan yang gagal tidak pernah dilaporkan
  berhasil.
- Pipeline blocklist: fetch/normalisasi atau snapshot dari cache → gabung entri
  lokal → validasi isi/anti-penyusutan → staging dan validasi CDB → swap atomik
  dengan satu generasi `.prev` yang disimpan → probe setelah swap dengan rollback
  otomatis. Build yang gagal tidak pernah menggantikan daftar aktif; lihat
  runbook untuk ukuran CDB, retensi, dan perintah rollback manual.
- Penulisan ACL klien menghasilkan set nftables `trustng_dns` dan baru dianggap
  diterapkan setelah pembacaan ulang kernel memverifikasi loopback dan alamat
  operator yang diharapkan. Mengecualikan operator saat ini dijaga dengan
  konfirmasi ketik.
- TProxy memakai flag listener transparan Unbound ditambah tabel prerouting
  `inet mangle` dan policy routing fwmark `0x1` lewat tabel 100. Helper
  memvalidasi dan memverifikasi status nftables/routing; route manual yang sudah
  ada diadopsi, sedangkan pembersihan hanya menghapus status yang tercatat milik
  dnsku.
- Opsi bloomfilter memakai engine Unbound yang di-patch dan memerlukan restart
  yang dikonfirmasi; `bloomfilter-size` mengalokasikan memori kira-kira dua kali
  ukuran yang dikonfigurasi. Zona manual dirender sebagai
  `local-zone "zone." bloomfilter`; zona runtime yang terdeteksi otomatis
  terpisah dan dapat dihapus lewat operasi helper yang diaudit.
- SafeSearch dirender sebagai RPZ dan divalidasi dengan Unbound; DNS Inspector
  hanya mengirim query ke resolver lokal di `127.0.0.1:53`. Perubahan yang hanya
  berlaku saat startup diklasifikasikan untuk restart dan memerlukan konfirmasi
  eksplisit; lihat [`docs/runbook.md`](docs/runbook.md) untuk langkah
  verifikasi dan pemulihan.

## Lisensi

YasuraDNS dirilis dengan [lisensi MIT](LICENSE). Patch Unbound di `patches/` mengikuti
lisensi aslinya (BSD 3-Clause dan lainnya); lihat [`patches/LICENSE`](patches/LICENSE).
Bloomfilter berasal dari
[hdais/unbound-bloomfilter](https://github.com/hdais/unbound-bloomfilter).
