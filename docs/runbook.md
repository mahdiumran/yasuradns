# YasuraDNS Control Plane — Runbook

Runbook ini mencakup instalasi, cutover, dan rollback control plane YasuraDNS v2
di Debian 12. Panel PHP lama di `/var/www/manage` **tidak dihapus atau diubah**
oleh proyek ini. Panduan memakai panel ada di `docs/panduan.md`, yang tampil di menu
**Dokumentasi**.

## Komponen

| Unit | User | Fungsi |
|---|---|---|
| `yasuradns-helper.service` | root | Helper operasi bertipe dengan hak istimewa di `/run/yasuradns/helper.sock` |
| `yasuradns.service` | `yasuradns:unbound` | Web API + SPA tertanam di socket `/run/yasuradns-web/web.sock` (di belakang nginx) |
| `yasuradns-smartdns.service` | sementara (`DynamicUser`) | SmartDNS opsional di `127.0.0.1:6053`; nonaktif sampai dinyalakan di menu **SmartDNS** |
| vhost nginx `/etc/nginx/sites-available/yasuradns` | — | Front end TLS di `:40443` (bawaan) |
| vhost nginx `/etc/nginx/sites-available/yasuradns-staging` | — | Listener staging di `:40444`, tidak aktif secara bawaan |

Path: DB `/var/lib/yasuradns/yasuradns.db`; socket helper `/run/yasuradns/helper.sock`;
staging Apply `/run/yasuradns/staging` (hanya root), staging blocklist
`/var/lib/yasuradns/staging`; versi `/var/lib/yasuradns/versions`; Unbound
`/etc/unbound`; CDB `/etc/unbound/db/blacklist.db` beserta
`/etc/unbound/db/blacklist.db.prev`.

## Build dan instalasi

```sh
sudo ./install.sh   # idempoten, tanpa pertanyaan
```

Dari `git clone`, installer mengunduh Go (versi dan checksum dipatok) ke
`/var/cache/yasuradns` lalu membangun `bin/yasuradns` setiap kali dijalankan. Paket rilis
sudah berisi binary, jadi langkah itu dilewati.

`install.sh` membuat user `yasuradns` (grup `unbound`) dan direktori data, membuat
grup `yasuradns-helper` (hanya berisi `yasuradns`), token helper acak di
`/etc/yasuradns/helper.token` (0640 `root:yasuradns-helper`) yang
disalin ke `/run/yasuradns/helper.token`, memasang binary ke `/usr/local/sbin/yasuradns`,
memasang dan mengaktifkan kedua unit systemd, serta menaruh template nginx di
`/etc/nginx/sites-available/`.

Sertifikat TLS: jika `/etc/nginx/ssl/yasuradns.crt` tidak ada atau tidak memiliki
ekstensi SAN, file yang ada dicadangkan dengan stempel waktu UTC lalu dibuat
sertifikat self-signed dengan SAN untuk hostname dan semua alamat IP lokal
global. Sertifikat yang sudah memiliki SAN dipertahankan. Fingerprint SHA-256
sertifikat aktif dicetak di akhir instalasi.

Pada server tanpa panel lama, installer juga mengaktifkan vhost yasuradns di nginx dan,
bila basis data belum punya akun, membuat superuser `admin` dengan kata sandi acak
yang dicetak sekali di akhir. Bila `/var/www/manage` ada, vhost **tidak diaktifkan**
dan akun tidak dibuat; lanjutkan dengan [Cutover](#cutover). Jika vhost yasuradns yang
sudah ada berbeda dari template (misalnya disunting tangan), salinannya disimpan
sebagai `yasuradns.bak.<stempel-UTC>` sebelum ditimpa.

Uji instalasi tanpa menyentuh host: `./install.sh --dir /tmp/yasuradns-root`. Semua
penulisan berada di bawah direktori itu, perintah berhak istimewa hanya dicetak,
dan engine yang sudah ada di `<dir>/usr/local` wajib lolos verifikasi (mode ini
tidak pernah membangun Unbound).

Migrasi dari panel lama (panel lama hanya dibaca, tidak diubah):

```sh
sudo yasuradns migrate --dry-run   # laporan saja, tidak menulis apa pun
sudo yasuradns migrate             # semi-otomatis: cadangkan, konfirmasi, impor ke draft
sudo yasuradns migrate --yes       # tanpa prompt, cadangan tetap dibuat
sudo yasuradns migrate --apply     # impor lalu terapkan (restart Unbound)
```

Flag lain: `--report FILE` (laporan JSON ke file baru), `--backup-dir DIR`
(bawaan `/var/backups/yasuradns`), `--force` (impor ulang ke draft, abaikan
peringatan memori). Panel web menolak menimpa `unbound.conf` lama sampai impor
selesai; sesudahnya draft dapat diterapkan dari Maintenance atau dengan
`--force --apply`. Impor juga bisa dijalankan dari menu **Impor** (superuser).
Akun lama diimpor nonaktif sampai kata sandinya direset.

Izin menimpa hanya berlaku untuk `unbound.conf` yang isinya persis sama
dengan saat impor (dicocokkan lewat sha256). Bila file itu diedit tangan
sesudah impor, apply ditolak `unmanaged_config_present` sampai impor diulang
(`--force`). Saat `yasuradns-helper` berjalan, `migrate --apply` menerapkan lewat
helper sehingga tidak bisa bertabrakan dengan apply dari panel; bila helper
mati, migrate memegang kunci `/var/lib/yasuradns/helper.lock` selama apply dan
helper baru bisa start setelah migrate selesai.

## Pembaruan panel

Maintenance → **Pembaruan panel** (superuser) memeriksa rilis terbaru di GitHub.
Jika ada versi baru, tombol **Perbarui** menjalankan `yasuradns-update@<versi>.service`,
yang bekerja berurutan:

1. Mengunduh paket dan menolaknya bila tanda tangan ed25519, checksum, atau
   nomor versinya tidak cocok. Versi yang sama atau lebih lama ditolak.
2. Berhenti tanpa mengubah apa pun bila ada job yang sedang berjalan.
3. Menghentikan panel, lalu mencadangkan binary, unit systemd, vhost, dan
   database ke `/var/backups/yasuradns/update` (tiga cadangan terakhir disimpan).
4. Menjalankan `install.sh` dari paket, lalu menunggu web dan helper menjawab
   dengan versi baru.
5. Bila gagal, semua yang dicadangkan dipulihkan dan versi lama dinyalakan lagi.

DNS tetap melayani selama pembaruan. Bila rilis membawa pin atau patch engine yang
berubah, `install.sh` juga membangun ulang Unbound (beberapa menit, panel mati
selama itu) lalu memulainya ulang sekali; lihat bagian engine. Pemulihan otomatis
mengembalikan panel, bukan engine. Vhost nginx yang berubah baru aktif setelah `systemctl reload nginx`.

```sh
journalctl -u 'yasuradns-update@*' -n 200     # log lengkap pembaruan
sudo systemctl start yasuradns-update@2.1.0   # menjalankannya tanpa panel
```

Bila pemulihan otomatis pun gagal (misalnya listrik mati di tengah proses),
pulihkan manual dari cadangan terbaru:

```sh
sudo systemctl stop yasuradns-metrics.timer yasuradns yasuradns-helper
sudo rm -f /var/lib/yasuradns/yasuradns.db-wal /var/lib/yasuradns/yasuradns.db-shm
sudo tar -xzpf /var/backups/yasuradns/update/NAMA-CADANGAN.tar.gz -C / --strip-components=1 files
sudo systemctl daemon-reload
sudo systemctl start yasuradns-helper yasuradns yasuradns-metrics.timer
```

### Menyiapkan rilis GitHub

Sekali saja, di komputer Anda. Simpan `yasuradns-release.pem` di tempat aman dan
jangan pernah di-commit:

```sh
openssl genpkey -algorithm ed25519 -out ~/yasuradns-release.pem
openssl pkey -in ~/yasuradns-release.pem -pubout -out internal/update/release.pub
gh secret set YASURADNS_RELEASE_KEY < ~/yasuradns-release.pem
git add internal/update/release.pub
```

Setiap rilis: tambahkan bagian `## [X.Y.Z] - tanggal` di `CHANGELOG.md` (menjadi
catatan rilis di panel), push commit, lalu tag `vX.Y.Z` yang lebih tinggi dari sebelumnya.
Workflow `.github/workflows/release.yml` menjalankan tes, mem-build,
menandatangani, dan menerbitkan rilis.

```sh
git tag v2.1.0 && git push origin v2.1.0
```

Server harus dipasang pertama kali dari paket rilis. Build dari git clone
(`git pull && ./install.sh`) atau `make build` sengaja tidak bisa memperbarui diri
dari panel: nama repo dan nomor versi hanya ditanam saat rilis dibuat. Server yang
sudah berjalan dari git clone boleh langsung ditimpa dengan paket rilis:

```sh
tar -xzf yasuradns-v2.1.0-linux-amd64.tar.gz && sudo ./yasuradns/install.sh
```

Orang yang menguasai akun GitHub dapat mengubah workflow dan memakai kunci di
Secrets, jadi aktifkan 2FA di GitHub. Bila kunci bocor, buat kunci baru dan pasang
rilis berikutnya secara manual di setiap server.

**Repo privat.** Buat *fine-grained personal access token* yang hanya boleh
mengakses repo ini dengan izin *Contents: Read-only*, lalu simpan di server.
Hanya root yang membacanya; panel web tidak pernah melihatnya:

```sh
sudo install -m 0600 /dev/null /etc/yasuradns/github.token
sudo nano /etc/yasuradns/github.token
```

## Cutover

1. Periksa layanan:

   ```sh
   systemctl status yasuradns-helper.service yasuradns.service
   curl -fsS --unix-socket /run/yasuradns-web/web.sock http://yasuradns/login >/dev/null
   ```

2. Periksa konfigurasi nginx:

   ```sh
   sudo nginx -t
   ```

3. (Staging, opsional) Aktifkan `yasuradns-staging` di `:40444`, reload nginx, lalu
   uji `https://<host>:40444/`. Hapus link-nya setelah selesai.

4. Aktifkan vhost cutover di `:40443` dalam jendela pemeliharaan singkat.
   Cadangkan dulu vhost lama, lalu lepaskan link-nya agar tidak ada dua listener
   di `:40443`. Nonaktifkan timer lama dan PHP (`php8.2-fpm`) hanya setelah
   panel baru dipastikan berfungsi. Jangan hapus `/var/www/manage`,
   `/var/lib/trustng-auth`, atau file konfigurasi lama.

   ```sh
   sudo cp -a /etc/nginx/sites-enabled/trustng /root/trustng-vhost.pre-cutover &&
     sudo rm -f /etc/nginx/sites-enabled/trustng /etc/nginx/sites-enabled/yasuradns-staging
   sudo ln -sf /etc/nginx/sites-available/yasuradns /etc/nginx/sites-enabled/yasuradns
   sudo nginx -t && sudo systemctl reload nginx
   # setelah login, penerapan, dan probe DNS berhasil:
   sudo systemctl disable --now update-blocklist.timer trustng-metrics.timer php8.2-fpm
   ```

   Belum ada timer blocklist milik yasuradns: setelah `update-blocklist.timer`
   dinonaktifkan, jalankan *Update Blacklist* dari UI secara berkala.

5. Buat superuser pertama dari konsol server (lihat "Superuser pertama dan
   pemulihan akun"), lalu login di `https://<host>:40443/`. Instalasi baru memakai
   nilai bawaan cache/bloomfilter; **Clients**, **Lamanlabuh**, dan **Sumber Blocklist**
   masih kosong dan harus diisi sebelum penerapan pertama.
6. Periksa status ACL dari UI dan dari kernel sebelum mengandalkannya:

   ```sh
   sudo systemctl is-enabled nftables.service
   sudo nft list table inet yasuradns_dns
   sudo nft list set inet yasuradns_dns client4
   sudo nft list set inet yasuradns_dns client6
   ```

   ACL dimuat sejak penerapan pertama: selama daftar **Clients** kosong, hanya
   server itu sendiri yang dilayani DNS. Tambahkan CIDR klien sebelum mengarahkan
   pengguna. Set yang dikelola (`client4` dan `client6`) selalu menyertakan loopback.
   Penerapan wajib gagal jika nftables nonaktif atau hasil pembacaan kernel
   tidak memuat anggota yang diharapkan. Alamat operator dilindungi oleh
   konfirmasi lockout eksplisit bila suntingan akan mengecualikannya; jangan
   melewati pengaman itu dengan menyunting file set hasil render secara langsung.

## Opsi DNS, SafeSearch, dan Inspector

SafeSearch adalah RPZ yang dikelola: control plane merender include RPZ beserta
file zonanya, lalu memvalidasi konfigurasi Unbound hasilnya. Jika build yang
terpasang tidak memiliki template RPZ yang didukung, opsi ini dilaporkan sebagai
tidak didukung, bukan diaktifkan tanpa efek. DNS Inspector hanya mengirim query
ke endpoint Unbound lokal `127.0.0.1:53`; ini bukan alat uji DNS jarak jauh
serbaguna. Vonis dan penjelasannya adalah keluaran diagnostik, bukan pengganti
pemeriksaan konfigurasi aktif dan status kernel.

**DNSSEC permisif** (`val-permissive-mode: yes`) membuat jawaban yang gagal
validasi DNSSEC tetap dikirim (tanpa flag AD), bukan SERVFAIL; berguna saat
domain lokal salah tanda tangan, tetapi melemahkan perlindungan DNSSEC.
**Auth-zone root lokal** adalah preset Komdigi (RFC 8806): Unbound menyalin zona
`.`, `arpa`, `in-addr.arpa`, dan `ip6.arpa` lewat transfer zona ke
`/var/lib/unbound/*.zone` dan memakainya hanya untuk lookup ke upstream
(`for-downstream: no`), dengan fallback ke resolusi normal bila transfer gagal.
Impor dari panel lama otomatis menyalakan preset ini bila konfigurasi lama
memiliki `auth-zone` untuk `.`, sehingga zona tidak terduplikasi di snippet.

Penerapan mengelompokkan pengaturan yang hanya berlaku saat startup dan
menampilkan alasannya sebelum aktivasi. Pengaturan/zona bloomfilter, pengaturan
cache, SafeSearch/RPZ, DNSSEC, IPv6, flag transparansi/listener TProxy, dan
perubahan opsi startup lainnya memerlukan restart Unbound yang dikonfirmasi;
perubahan file terkelola biasa dapat memakai reload bila didukung. Jika
konfirmasi ditolak, perubahan tidak diterapkan. Setelah restart yang
dikonfirmasi, helper memeriksa kesehatan Unbound dan memulihkan konfigurasi
sebelumnya bila gagal. Periksa job penerapan dan event terbaru sebelum mencoba
lagi:

```sh
sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
  "select id,status,created_at from jobs order by id desc limit 10;"
sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
  "select ts,kind,severity,title,detail_json from events where kind='unbound_crash' order by id desc limit 5;"
```

## TProxy dan policy routing

Mengaktifkan TProxy mengonfigurasi Unbound dengan `ip-transparent: yes`,
`interface-automatic: yes`, dan `udp-connect: no`, serta mengelola chain
prerouting nftables `table inet mangle`. Chain ini melewati jaringan lokal,
privat, dan reserved yang terdokumentasi, lalu mengalihkan secara transparan
UDP/TCP dengan port tujuan 53 ke `:53` dan memberi packet mark `0x1`. Policy
rule-nya melihat tabel 100, yang merutekan `local default dev lo scope host`;
IPv4 dan IPv6 diverifikasi secara terpisah. File `/etc/tproxy.conf` hasil render
diperiksa sintaksnya dengan `nft -c -f` sebelum dimuat, lalu helper membaca
kembali status kernel. Penulisan file yang berhasil saja bukan bukti bahwa
TProxy aktif.

Periksa status efektif:

```sh
sudo nft list table inet mangle
ip rule show
ip route show table 100
ip -6 rule show
ip -6 route show table 100
systemctl status yasuradns-tproxy-routing.service
```

`yasuradns-tproxy-routing.service` adalah pemanggilan helper bertipe sekali jalan
(oneshot) agar bertahan setelah boot; unit ini tidak menjalankan perintah shell.
Rule/route tabel 100 manual yang sudah ada dan cocok akan diadopsi dan dicatat
sebagai bukan milik yasuradns. Pembersihan hanya menghapus entri yang tercatat
milik yasuradns dan tidak pernah menghapus route hasil adopsi/manual atau tabel
nftables lain. Jika status melaporkan drift, bandingkan isi tabel dan keluaran
rule/route di atas sebelum mengubah status secara manual; sebisa mungkin
terapkan ulang lewat panel agar kepemilikan tetap benar. Menonaktifkan TProxy
membersihkan tabel nft terkelola dan entri policy routing milik yasuradns, lalu
memverifikasi bahwa semuanya sudah hilang.

Bila status benar tetapi query klien ke resolver lain tidak terjawab, periksa
`src_valid_mark`. Nilai `1` (biasanya dipasang WireGuard/`wg-quick`) membuat kernel
membuang semua paket yang dialihkan. Ubah ke `0` hanya bila WireGuard di server ini
tidak merutekan seluruh trafik (`AllowedIPs = 0.0.0.0/0`), karena mode itu membutuhkannya:

```sh
cat /proc/sys/net/ipv4/conf/all/src_valid_mark
sudo sysctl -w net.ipv4.conf.all.src_valid_mark=0
```

TProxy hanya mengalihkan trafik masuk. Query SmartDNS dan Unbound ke upstream
adalah trafik keluar, jadi tidak ikut teralihkan. Bila router di depan yang
mengalihkan port 53 ke server ini, kecualikan alamat server ini agar tidak berputar.

## SmartDNS

`install.sh` mengunduh biner resmi SmartDNS dengan versi dan checksum terkunci ke
`/usr/local/sbin/yasuradns-smartdns`. Bila unduhan gagal, instalasi tetap
selesai; jalankan `install.sh` lagi sebelum menyalakan fiturnya. Panel menulis
`/etc/yasuradns-smartdns.conf` dan menyalakan unitnya saat Apply.

Unbound tetap di depan dan meneruskan domain terpilih ke `127.0.0.1:6053` lewat
TCP dengan `forward-first`, sehingga ia mencari sendiri saat SmartDNS mati.
Jawaban SmartDNS tidak membawa tanda tangan DNSSEC, maka domain terpilih diberi
`domain-insecure`, dan mode semua domain melepas modul `validator`.

```bash
systemctl status yasuradns-smartdns
journalctl --namespace=+yasuradns-smartdns -u yasuradns-smartdns -n 50   # log-nya terpisah
dig @127.0.0.1 -p 6053 www.tiktok.com   # langsung ke SmartDNS
```

## Opsi dan zona bloomfilter

Engine yang sudah di-patch mendukung `bloomfilter-size`, `bloomfilter-interval`,
`bloomfilter-threshold`, dan `bloomfilter-ratelimit` (bawaan `256m`, `86400`,
`200`, dan `1000`). Memori bloomfilter kira-kira dua kali `bloomfilter-size`
(mis. `256m` sekitar 512 MB); perhitungkan ini bersama cache Unbound dan memori
sistem. Perubahan hanya berlaku saat startup, sehingga konfirmasi restart
eksplisit di dialog penerapan wajib diberikan. Build engine yang di-patch dan
direktifnya dijelaskan di
[Build engine Unbound](#build-engine-unbound-supervisi-dan-bukti-crash).

Zona manual adalah konfigurasi persisten yang dirender ke
`/etc/unbound/bloomfilter.conf` dengan sintaks berikut:

```conf
local-zone: "ads.example." bloomfilter
```

Masukkan domain/zona di UI; nilainya dinormalisasi menjadi nama zona berakhiran
titik. Zona manual dapat disunting di konfigurasi. Zona runtime yang terdeteksi
otomatis adalah daftar terpisah yang hanya-baca; menghapusnya memakai operasi
unbound-control bertipe yang diaudit dan tidak sama dengan menghapus zona
manual. Jika daftar runtime tidak tersedia karena kemampuan engine/control yang
terpasang tidak didukung, anggap itu status tidak didukung, bukan daftar kosong.

## Pengguna, peran, 2FA, keamanan, dan maintenance (M5)

### Matriks peran

| Kemampuan | superuser | noc | viewer |
|---|---|---|---|
| Melihat semua halaman dan audit | ya | ya | ya |
| Menyunting konfigurasi DNS, menerapkan, mengembalikan draft | ya | ya | tidak |
| Maintenance rutin: Reload/Restart Unbound, Update Blacklist | ya | ya | tidak |
| Hapus Log & Statistik, Reset ke Default, Reboot Server | ya | tidak | tidak |
| Halaman Pengguna (buat, ubah peran, nonaktifkan, hapus, reset kata sandi, cabut sesi) | ya | tidak | tidak |
| Halaman Keamanan (lockout, fail2ban, port web/SSH) | ya | tidak | tidak |
| Impor / rollback konfigurasi | ya | tidak | tidak |

Panggilan yang ditolak mengembalikan HTTP 403; UI menonaktifkan atau
menyembunyikan kontrolnya. Menonaktifkan pengguna, mereset kata sandi, atau
mencabut sesi langsung membatalkan sesi pengguna tersebut.

Logout, ganti kata sandi, 2FA, dan sesi milik sendiri tersedia untuk semua peran.

Isi `panel-custom.conf` hanya diterima bila berasal dari impor yang dijalankan di
server ini; sidik jarinya dicatat di `/etc/yasuradns/panel-custom.sha256`. Penolakan
muncul sebagai `custom_conf_unapproved`: jalankan impor ulang, atau pulihkan
`/etc/yasuradns` dari cadangan.

### Superuser pertama dan pemulihan akun

Instalasi tidak membuat akun apa pun. Buat superuser pertama dari konsol server:

```sh
sudo -u yasuradns yasuradns admin set-password --username admin
```

Kata sandi (minimal 12 karakter) diketik dua kali tanpa ditampilkan, atau dibaca
satu baris dari stdin. Perintah yang sama memulihkan akun yang terkunci: kata
sandi diganti, akun diaktifkan dan dijadikan superuser, sesinya dicabut, dan
semua lockout login dibersihkan. Tambahkan `--disable-2fa` bila perangkat TOTP
hilang. Basis data harus sudah ada (start `yasuradns.service` lebih dulu).

### Autentikasi dua faktor (TOTP)

- Aktifkan di **Akun**: pindai kode QR atau ketik kunci manual (RFC 6238: SHA-1,
  30 detik, 6 digit), lalu masukkan kode saat ini; spasi di tengah kode boleh
  ikut. Kunci yang sama ditampilkan lagi selama 15 menit bila setup dibuka ulang,
  sehingga dua aplikasi bisa didaftarkan. Sesudah 2FA aktif, kunci tidak
  ditampilkan lagi. 10 kode pemulihan sekali pakai ditampilkan **sekali
  saja**; simpan secara offline.
- Dengan 2FA aktif, login terdiri dari dua langkah: kata sandi, lalu kode 6
  digit atau satu kode pemulihan (tantangan kedaluwarsa setelah 5 menit;
  kegagalan dihitung ke lockout login). Kode pemulihan hanya berlaku sekali.
- Di Akun, pengguna dapat membuat ulang kode pemulihan atau menonaktifkan 2FA;
  keduanya memerlukan kata sandi saat ini.
- **Perangkat hilang, kode pemulihan masih ada:** login dengan kode pemulihan,
  lalu nonaktifkan 2FA di Akun dan daftarkan perangkat baru.
- **Perangkat dan kode hilang (sengaja tidak ada jalur lewat UI):** root di host
  dapat menghapusnya langsung; jalankan di host (layanan tidak perlu
  dihentikan):

  ```sh
  sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
    "UPDATE users SET totp_enabled=0, totp_secret_enc=NULL WHERE username='NAME';
     DELETE FROM recovery_codes WHERE user_id=(SELECT id FROM users WHERE username='NAME');"
  ```

  Pengguna lalu login hanya dengan kata sandi dan mendaftar ulang. Superuser
  juga dapat mereset kata sandi pengguna lain (halaman Pengguna) tetapi tidak
  dapat menonaktifkan 2FA pengguna tersebut.
- Secret TOTP dienkripsi saat disimpan dengan kunci AES di `secret.key`, yang
  berada di sebelah database (`/var/lib/yasuradns/secret.key`, dibuat otomatis saat
  start pertama). **Cadangkan bersama database.** Jika hilang atau diganti,
  semua secret TOTP yang terdaftar tidak dapat didekripsi dan 2FA semua
  pengguna harus dihapus dengan SQL di atas. Jangan commit atau bagikan file ini.

### Lockout dan fail2ban (Keamanan)

- Lockout login: 5 kali gagal login dari satu IP dalam 15 menit akan mengunci
  IP tersebut. Daftar **Lockout login** menampilkan IP yang terkunci beserta
  sisa waktunya; **Buka** membuka kunci (diaudit sebagai
  `security.lockout.unlock`) dan **Whitelist** menambahkan IP ke whitelist
  fail2ban.
- Jail SSH fail2ban: pengaturan (aktif, bantime, findtime, maxretry) dan
  whitelist ditulis ke `/etc/fail2ban/jail.d/yasuradns.local` (`ignoreip` berisi
  loopback ditambah whitelist). Helper memvalidasi, menulis, me-reload, dan
  membaca kembali nilai yang aktif; jika ada kegagalan, file sebelumnya
  dipulihkan (atau file baru dihapus) dan di-reload, lalu panel melaporkan
  galatnya. IP yang diblokir dapat di-unban dari daftar.
- Installer memasang `fail2ban` dan mengarahkan jail sshd ke jurnal systemd
  (`/etc/fail2ban/jail.d/yasuradns-backend.conf`). Jika paketnya dihapus, bagian ini menampilkan "fail2ban tidak
  terpasang" dan form pengaturan dinonaktifkan; tidak ada yang ditulis. Pasang
  paketnya (`apt install fail2ban`) lalu muat ulang halaman. Jika terpasang
  tetapi jail sshd tidak aktif, daftar akan menyebutkannya; aktifkan lewat form
  pengaturan.
- Rollback manual: hapus `/etc/fail2ban/jail.d/yasuradns.local` lalu
  `systemctl reload fail2ban`.

### Mengubah port web dan SSH

1. Keamanan → Port layanan. Masukkan port baru dan ketik `UBAH PORT`
   (peka huruf besar/kecil) di kolom konfirmasi; tombol tetap nonaktif sampai
   keduanya valid.
2. Port harus 1024–65535 (SSH juga boleh memakai 22), bukan 53, dan belum
   dipakai listening. Perubahan port web hanya ditawarkan bila vhost nginx
   yasuradns ada.
3. Helper hanya menyunting file milik yasuradns: vhost nginx
   (`/etc/nginx/sites-available/yasuradns`, `listen`) atau drop-in sshd
   `/etc/ssh/sshd_config.d/yasuradns-port.conf`. Helper menjalankan `nginx -t` /
   `sshd -t`, me-reload, lalu memverifikasi lewat `ss` bahwa port baru sudah
   listening. Jika ada langkah yang gagal, file sebelumnya dipulihkan dan
   layanan di-reload lagi; API mengembalikan galat dan baris audit mencatat
   `failure`.
4. Setelah port web berubah, panel mengalihkan ke URL baru; alamat lama tidak
   berlaku lagi. Untuk SSH, port lama tetap terbuka jika didefinisikan di
   `/etc/ssh/sshd_config` utama (hanya drop-in yasuradns yang dikelola) — buka
   firewall untuk port baru sebelum menutup sesi Anda.
5. `install.sh` mempertahankan port web yang diubah lewat panel saat instalasi
   ulang (membaca `listen` dari vhost yang ada dan memakainya kembali, bukan
   mengembalikan ke 40443).
6. Rollback manual: kembalikan port `listen` di vhost atau hapus
   `yasuradns-port.conf`, lalu `nginx -t && systemctl reload nginx` /
   `sshd -t && systemctl reload ssh`.

### Aksi maintenance

| Aksi | Siapa | Efek |
|---|---|---|
| Reload Unbound | superuser, noc | Me-reload konfigurasi aktif; tanpa restart. |
| Restart Unbound | superuser, noc | Restart dan menunggu sehat; bukti crash ditampilkan bila gagal. |
| Update Blacklist | superuser, noc | Menjalankan job update blocklist dengan log langsung (lihat bagian CDB). |
| Hapus Log & Statistik | superuser | Frasa ketik `HAPUS`; mengosongkan log query DNS, log job yang selesai, counter Unbound, dan riwayat grafik. Audit, kejadian, dan konfigurasi dipertahankan. Tidak dapat dibatalkan. |
| Pembaruan panel | superuser | Frasa ketik `UPDATE`; memasang rilis GitHub yang ditandatangani (lihat bagian Pembaruan panel). |
| Reset ke Default | superuser | Frasa ketik `RESET`; job dengan log langsung. |
| Reboot Server | superuser | Frasa ketik `REBOOT`; terpisah dari reload/restart. |

**Cakupan reset.** Snapshot kondisi saat ini disimpan terlebih dahulu
(pulihkan dari Riwayat konfigurasi). Reset mengembalikan ke nilai bawaan
instalasi baru: whitelist, blacklist, sumber blocklist, forwarder, resolver,
hosts, opsi DNS, dan Lamanlabuh. **Dipertahankan:** pengguna, kata sandi, 2FA,
sesi, audit, port web dan SSH, pengaturan dan whitelist fail2ban, set CIDR
Clients, toggle TProxy (`tproxy_enabled`), dan konfigurasi jaringan. Hasilnya
diterapkan lewat pipeline penerapan biasa dan dikembalikan bila gagal, sehingga
reset yang gagal membiarkan kondisi sebelumnya tetap berlaku. Toggle TProxy yang
dipertahankan adalah nilai yang terakhir *diterapkan*; toggle draft yang belum
diterapkan dibuang.

**Reboot.** Baris audit ditulis sebelum `systemctl reboot` dijalankan. Panel
lalu memberi tahu bahwa koneksi akan terputus dan tidak merespons sampai server
kembali; unit nginx, helper, dan web start saat boot. Di lingkungan dev
(`serve --dev`) reboot hanya disimulasikan dan tidak ada yang di-reboot.

### Audit

Aksi peran, pengguna, lockout, fail2ban, port, dan maintenance ditulis ke tabel
audit (`GET /api/audit`), mis. `user.create`, `security.lockout.unlock`,
`security.fail2ban.settings`, serta entri perubahan port dan reset/reboot.
Menu **Sistem → Audit** (khusus superuser) menampilkan 100/500/1000 entri
terakhir dengan saringan teks, nama pengguna, IP, hasil, log job, dan detail
sebelum/sesudah. Peran NOC/viewer tetap menerima baris audit (untuk Dashboard)
tetapi tanpa `before_json`/`after_json`.

### Tes end-to-end

`cd web && npx playwright test` menjalankan server sendiri di `127.0.0.1:18090`
(mode dev, root sementara). `e2e/security-maintenance.spec.ts` mencakup hal-hal
di atas dengan operasi helper yang disimulasikan; kasus lockout memakai
`X-Forwarded-For` (hanya dihormati dari loopback) sehingga 127.0.0.1 yang dipakai
bersama tidak pernah terkunci.

## Rotasi token helper

Proses web membaca `/run/yasuradns/helper.token`; helper memverifikasinya bersama
UID peer. Untuk merotasi, ganti `/etc/yasuradns/helper.token` lalu restart
`yasuradns-helper.service` kemudian `yasuradns.service`. Unit helper menyalin token
persisten ke direktori runtime setiap kali start.

Akses helper: socket `/run/yasuradns/helper.sock` dimiliki `root:yasuradns-helper`
(0660) dan helper hanya menerima UID root dan user `yasuradns`
(`--client-user yasuradns --socket-group yasuradns-helper`). Grup `unbound` sengaja
tidak dipakai karena daemon Unbound juga berjalan di grup itu. Path file CDB
dan staging dari pemanggil harus berada di bawah `/etc/unbound/db/` atau
`/var/lib/yasuradns/` dan tidak boleh melalui symlink; selain itu ditolak
`bad_request`. Path tujuan Apply selalu ditentukan helper, bukan pemanggil. Instalasi lama: jalankan
ulang `install.sh` agar grup dibuat dan token dipindah ke grup baru, lalu
restart `yasuradns-helper.service` kemudian `yasuradns.service`.

Akses web: `yasuradns.service` mendengarkan di socket `/run/yasuradns-web/web.sock`
(bukan TCP 8090). Alamat klien dari `X-Forwarded-For` hanya dipercaya bila
penghubungnya root atau `www-data` (nginx), jadi pengguna lokal tidak bisa
memalsukan IP untuk menghindari lockout. Saat upgrade, `install.sh` merender
ulang vhost nginx ke socket ini (vhost lama dicadangkan `.bak.*`); jalankan
`nginx -t` lalu reload nginx bersamaan dengan restart `yasuradns.service`.

## Rollback

- **Rollback konfigurasi:** gunakan *Riwayat konfigurasi* di UI untuk
  menerapkan ulang revisi sebelumnya, atau jalankan ulang rollback penerapan
  lewat pipeline penerapan berbasis helper. Penerapan yang gagal memulihkan
  snapshot dan mencatat job sebagai `Gagal (dikembalikan)`.
- **Rollback cutover:** kembalikan vhost lama dari cadangan pra-cutover,
  aktifkan lagi timer dan PHP-FPM lama, lalu hentikan yasuradns. `/var/www/manage`,
  `/var/lib/trustng-auth`, dan snapshot `/etc/unbound` tidak pernah dihapus.

  ```sh
  sudo rm -f /etc/nginx/sites-enabled/yasuradns /etc/nginx/sites-enabled/yasuradns-staging
  sudo cp -a /root/trustng-vhost.pre-cutover /etc/nginx/sites-enabled/trustng
  sudo systemctl enable --now php8.2-fpm update-blocklist.timer trustng-metrics.timer
  sudo nginx -t && sudo systemctl reload nginx
  sudo systemctl disable --now yasuradns-metrics.timer yasuradns.service yasuradns-helper.service
  ```
- **Rollback layanan:** hentikan dan nonaktifkan `yasuradns.service` dan
  `yasuradns-helper.service`; `/var/lib/yasuradns/yasuradns.db` dan versi-versinya tetap ada
  untuk diperiksa. Pulihkan `/etc/unbound` dari `/var/lib/yasuradns/versions` atau
  cadangan jika file terkelola sudah sempat diterapkan.

- **Rollback migrasi:** setelah `yasuradns migrate` diterapkan, kembalikan
  konfigurasi lama dari cadangan yang disebut di akhir keluaran perintah itu,
  lalu bersihkan firewall buatan panel baru:

  ```sh
  sudo systemctl disable --now yasuradns-metrics.timer yasuradns yasuradns-helper yasuradns-tproxy-routing yasuradns-smartdns
  sudo tar -xzpf /var/backups/yasuradns/yasuradns-backup-….tar.gz -C / --strip-components=1 files/etc
  sudo nft delete table inet yasuradns_dns
  sudo nft delete table inet mangle                    # hanya bila TProxy aktif
  sudo ip rule del fwmark 0x1 lookup 100
  sudo ip -6 rule del fwmark 0x1 lookup 100
  sudo systemctl restart unbound
  ```

  Bila panel lama memakai `/etc/nftables.conf`, jalankan juga
  `sudo systemctl reload nftables`.

## Operasi CDB blocklist, retensi, dan fallback

Status blocklist tersebar di:

| Path | Fungsi |
|---|---|
| `/var/lib/yasuradns/blocklist/source.norm` | Snapshot ternormalisasi dari fetch upstream terakhir yang berhasil |
| `/var/lib/yasuradns/staging/blocklist/` | `blacklist.db.new`, `trust.txt`, dan `trust.count` yang di-staging sebelum swap |
| `/etc/unbound/db/blacklist.db` | CDB aktif yang dipakai `filter-database` Unbound |
| `/etc/unbound/db/blacklist.db.prev` | CDB aktif sebelumnya yang disimpan untuk rollback (satu generasi secara bawaan) |
| `/etc/unbound/db/trust.txt` | Daftar domain tepercaya terurut yang diekspor oleh build |
| `/etc/unbound/db/trust.count` | Jumlah domain yang sesuai dengan build aktif |

**Alur update normal.** *Bangun & terapkan* (atau `POST /api/blocklist/update`)
menjalankan operasi bertipe `blocklist.update`. Fetch penuh memeriksa sumber
HTTPS yang ada di allowlist, menormalisasi entri, dan menulis `source.norm`;
rebuild lokal saja (`{"fetch": false}`) memakai ulang `source.norm` yang
tersimpan ditambah blacklist manual saat ini tanpa fetch ulang. Rebuild lokal
berjalan otomatis setelah Terapkan bila blacklist manual berubah. Pipeline
memvalidasi daftar gabungan sebelum build: minimal 1.000 domain, minimal
100.000 byte, bukan halaman HTML/galat, dan tidak menyusut lebih dari 20%
dibanding jumlah aktif sebelumnya. CDB staging dibangun dan divalidasi lebih
dulu, lalu di-swap secara atomik dengan `blacklist.db.prev`; probe kesehatan
setelah swap wajib lolos, jika tidak, CDB sebelumnya dipulihkan otomatis dan
daftar aktif tidak berubah. Kegagalan validasi atau swap dicatat sebagai event
kritis `blocklist_update_failed` serta baris audit/job yang gagal; tidak pernah
dilaporkan sebagai berhasil.

**Pemakaian disk.** Daftar Komdigi dari upstream dapat menghasilkan CDB
berukuran ratusan megabyte. `blacklist.db` aktif, `blacklist.db.prev` yang
disimpan, dan build staging dapat ada bersamaan selama update, jadi periksa
ruang kosong sebelum build manual:

```sh
ls -lh /etc/unbound/db/blacklist.db* /var/lib/yasuradns/staging/blocklist/ 2>/dev/null
df -h /etc/unbound /var/lib/yasuradns
```

Secara bawaan hanya satu CDB sebelumnya yang disimpan; jangan memangkas lebih
dari generasi itu selama rollback mungkin masih diperlukan.

**Memeriksa job dan kegagalan.** Metadata run terbaru disimpan di
`blocklist_runs` dan setiap job mengalirkan tahapannya (`fetch`, `normalize`,
`merge`, `validate`, `build`, `stage-validate`, `trust`, `swap`) di log job.
Periksa kegagalan terbaru dan buktinya:

```sh
sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
  "select id,status,health,source_count,domain_count,prev_count,build_ms,started_at,finished_at from blocklist_runs order by id desc limit 10;"
sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
  "select ts,kind,severity,title,detail_json from events where kind like 'blocklist%' order by id desc limit 10;"
```

**Fallback/rollback manual.** Jika probe swap gagal, helper memulihkan
`blacklist.db` dari `.prev` secara otomatis. Jika Anda harus melakukan rollback
manual saat helper tidak tersedia, biarkan kedua file tetap utuh dan pulihkan
database aktif sebelumnya secara atomik, lalu reload Unbound:

```sh
sudo sha256sum /etc/unbound/db/blacklist.db /etc/unbound/db/blacklist.db.prev
sudo install -m 0644 -o unbound -g unbound /etc/unbound/db/blacklist.db.prev /etc/unbound/db/blacklist.db.new
sudo mv -f /etc/unbound/db/blacklist.db.new /etc/unbound/db/blacklist.db
sudo -u unbound /usr/local/sbin/unbound-control reload
```

Setelah rollback, bangun ulang metadata trust dengan menjalankan lagi job update
dari cache agar `trust.txt` dan `trust.count` sesuai dengan CDB yang dipulihkan.
Jangan hapus `blacklist.db.prev` sampai build yang dipulihkan dipastikan sehat.

## Diagnostik

```sh
journalctl -u yasuradns-helper.service -u yasuradns.service -f
sudo sqlite3 /var/lib/yasuradns/yasuradns.db 'select id,status,created_at from jobs order by id desc limit 10;'
sudo sqlite3 /var/lib/yasuradns/yasuradns.db 'select ts,actor_id,action,result,summary from audit order by id desc limit 20;'
```

Protokol socket helper: satu frame JSON per baris lewat
`/run/yasuradns/helper.sock`, enum `op` tertutup, pemeriksaan token + UID peer,
serta frame streaming `step`/`log`/`result`/`error`. String perintah shell
tidak pernah diterima.

### Smoke test on-box

`scripts/smoke/onbox.sh` hanya membaca: status layanan, `/api/health` lokal
dan lewat nginx, `unbound-checkconf`, resolusi DNS, CDB blocklist, ruleset
nftables, path legacy yang harus tetap ada, dan `yasuradns migrate --dry-run`.
Skrip ini tidak me-restart, menulis, atau menghapus apa pun. Langkah yang
mengubah state (reboot, kill Unbound, ganti port, rollback) dicetak sebagai
checklist manual untuk jendela maintenance.

```sh
sudo scripts/smoke/onbox.sh                    # port web default 40443
sudo scripts/smoke/onbox.sh --web-port 40444   # saat vhost cutover sementara
```

Exit code non-nol berarti ada cek otomatis yang gagal (ditandai `GAGAL`).

## Build engine Unbound, supervisi, dan bukti crash

YasuraDNS tidak pernah menyalin atau bergantung pada binary Unbound vendor yang
terkunci. Engine dibangun dari source upstream yang di-pin ditambah
`patches/filterdb.patch` dan `patches/bloomfilter.patch`, lalu diverifikasi
untuk `filter-database` dan keempat direktif `bloomfilter-*`.

### Source yang di-pin dan build yang dapat direproduksi

`engine/unbound-version.env` mem-pin `UNBOUND_VERSION=1.26.0`, URL upstream,
dan checksum SHA-256, serta menyebutkan kedua file patch. Untuk memperbarui pin,
ubah versi/URL/SHA-256 setelah memeriksa rilis upstream, perbarui kedua patch
terhadap tree hasil ekstrak yang bersih (`patch -p1 --dry-run` harus lolos),
lalu jalankan ulang smoke test build.

Prasyarat build di Debian 12: `build-essential`, `libevent-dev`, `libssl-dev`,
`libexpat1-dev`, `bison`, `flex`, `curl`, `patch`, `tar`, `ca-certificates` (dipasang otomatis
oleh `install.sh` bila engine perlu dibangun). Tarball rilis sudah berisi source
parser/lexer hasil generate; kedua patch memperbaruinya.

```sh
./build-unbound.sh --work /tmp/yasuradns-unbound-build --out /tmp/unbound-out
./scripts/unbound/verify-engine.sh /tmp/unbound-out
sudo ./build-unbound.sh --install
```

`build-unbound.sh` mengunduh dengan `curl -fsSL` ke file (tidak pernah
menyalurkan skrip jarak jauh ke shell), memverifikasi SHA-256 dengan
`sha256sum -c`, mengekstrak ke direktori sementara, menerapkan kedua patch,
mengonfigurasi dan membangun Unbound, menjalankan smoke check `unbound-checkconf`
untuk `filter-database:` dan keempat direktif `bloomfilter-*`, menyalin binary
hasil build ke `--out`, dan baru setelah itu boleh memasang. Dengan `--install`
skrip ini mencadangkan `/usr/local/sbin/unbound*` yang ada ke
`/usr/local/lib/yasuradns/unbound.prev/`, mengganti `unbound`, `unbound-checkconf`,
dan `unbound-control` secara atomik, lalu memverifikasi prefix yang terpasang
sekali lagi. Build atau verifikasi yang gagal tidak pernah menimpa binary yang
terpasang.

`install.sh` memverifikasi engine patch yang sudah terpasang terlebih dahulu;
jika tidak ada atau tidak didukung, skrip memanggil
`build-unbound.sh --install` dan berhenti jika verifikasi tetap gagal.

Engine juga dibangun ulang bila pin atau patch berubah sejak build terakhir
(checksum di `/usr/local/lib/yasuradns/engine.sha256`). DNS tetap melayani selama
build, lalu Unbound dimulai ulang sekali (jeda sekitar 2 detik). Bila build gagal,
engine lama tetap dipakai. Kembali ke engine sebelumnya:

```sh
sudo install -m 0755 /usr/local/lib/yasuradns/unbound.prev/unbound* /usr/local/sbin/
sudo systemctl restart unbound
```

### Drop-in supervisi

`systemd/unbound-yasuradns.conf` dipasang sebagai
`/etc/systemd/system/unbound.service.d/10-yasuradns.conf`:

- `Restart=always`, `RestartSec=2`
- `StartLimitIntervalSec=60`, `StartLimitBurst=5`

Unbound yang mati akan di-restart otomatis; crash loop berhenti setelah lima
percobaan dalam 60 detik alih-alih tersembunyi selamanya. Periksa properti
efektifnya:

```sh
systemctl show unbound.service \
  -p ActiveState -p SubState -p UnitFileState -p Restart -p RestartUSec \
  -p StartLimitIntervalUSec -p StartLimitBurst
systemctl is-enabled unbound.service
```

Helper menjalankan pemeriksaan `systemctl show` bertipe yang sama setelah
penerapan/reload/restart serta lewat `engine.supervision_check` /
`engine.status`; penerapan gagal dan dikembalikan jika Unbound tidak aktif atau
unitnya tidak enabled/tersupervisi.

### Bukti crash dan event

Saat aktivasi/restart gagal atau crash/restart tercatat, helper mengumpulkan:
status layanan, baris journal terbaru yang dibatasi (`journalctl -u unbound`,
maksimal 50 baris), ketersediaan coredump di `/var/lib/systemd/coredump`, id
revisi terakhir yang diterapkan, id job aktif, SHA-256 dari
`/etc/unbound/db/blacklist.db` dan `.prev`, serta apakah swap CDB sedang
berlangsung. Bukti ditulis ke tabel `events` dengan kind `unbound_crash` dan
judul `Unbound crash/restart terdeteksi`; severity `critical` bila layanan tidak
aktif atau swap sedang berlangsung, selain itu `warning`. Payload yang dibatasi
tetap tersimpan walaupun journal kosong/tidak tersedia.

Periksa bukti:

```sh
sudo sqlite3 /var/lib/yasuradns/yasuradns.db \
  "select ts,severity,title,detail_json from events where kind='unbound_crash' order by id desc limit 5;"
sudo journalctl -u unbound -n 50 --no-pager
```

Operasi helper bertipe yang disediakan di M2: `engine.support_check`,
`engine.supervision_check`, `engine.status`, `engine.record_crash`, dan
`engine.update`. Binary yang tidak didukung ditolak dengan `engine_unsupported`
sebelum ada penulisan penerapan; penerapan juga menjalankan preflight dukungan
sebelum menulis ke staging/produksi.

### Update engine dan rollback ke binary sebelumnya

`engine.update` (payload bertipe `{"candidate_dir":"/path/to/out"}`; direktori dan
isinya harus milik root dan tidak dapat ditulis pengguna lain)
memvalidasi direktori kandidat yang berisi `unbound`, `unbound-checkconf`, dan
`unbound-control` yang dapat dieksekusi dengan probe checkconf yang sama sebelum
menyentuh set yang terpasang. Jika berhasil, binary saat ini dicadangkan ke
`/usr/local/lib/yasuradns/unbound.prev/`, dipasang secara atomik dengan fsync,
`unbound` di-restart lewat `/usr/bin/systemctl restart unbound`, lalu binary
terpasang dan supervisinya diperiksa. Jika verifikasi pemasangan, restart, atau
pemeriksaan kesehatan gagal, binary sebelumnya dipulihkan, Unbound di-restart
lagi, dan dilaporkan `rolled_back: true`; operasi ini juga mencatat event
`engine_update` dan baris audit.

Rollback manual (jika helper tidak tersedia):

```sh
sudo systemctl stop unbound
sudo install -m 0755 /usr/local/lib/yasuradns/unbound.prev/unbound /usr/local/sbin/unbound
sudo install -m 0755 /usr/local/lib/yasuradns/unbound.prev/unbound-checkconf /usr/local/sbin/unbound-checkconf
sudo install -m 0755 /usr/local/lib/yasuradns/unbound.prev/unbound-control /usr/local/sbin/unbound-control
sudo systemctl start unbound
sudo ./yasuradns/scripts/unbound/verify-engine.sh /usr/local   # dari folder paket rilis
```

## Sampler metrik, retensi, dan API statistik (M6)

- `yasuradns-metrics.timer` berjalan setiap menit (`OnCalendar=*:0/1`, `Persistent=true`) dan menjalankan `yasuradns sampler`
  (`yasuradns-metrics.service`, oneshot, user `yasuradns`, grup `unbound`). Sampler membaca `unbound-control stats_noreset`
  lewat op bertipe `stats.dump` milik helper, menyimpan **delta** per menit di `metrics_samples`, lalu menghitung ulang
  rollup untuk 2 jam terakhir dan memangkas data lama. Periksa: `systemctl list-timers yasuradns-metrics.timer`,
  `journalctl -u yasuradns-metrics.service -n 20`, `/usr/local/sbin/yasuradns sampler --dry-run`.
- Retensi (pemakaian disk terbatas): mentah 7 hari (<= 10.080 baris), rollup 1 menit 30 hari (<= 43.200), rollup 1 jam
  1 tahun (<= 8.760).
- Aturan rollup: counter dijumlahkan; p50 dibobot per query; p95/p99 diambil maksimum (batas atas); klien live diambil
  maksimum; CPU/RSS/disk/suhu dirata-rata. Load average hanya disimpan di baris mentah (tidak di rollup).
- Semantik degraded: jika Unbound mati, `stats_noreset` timeout (5 detik), atau mengembalikan data rusak, sampler
  menyimpan baris dengan `unbound_ok=0`, keluar dengan kode bukan nol, dan menulis paling banyak satu event
  `sampler_error` per 15 menit. API melaporkan `unbound_ok:false` beserta alasan `degraded`; nilai tidak pernah diganti
  nol. Menit tanpa sampel sehat menjadi celah di rollup. Counter yang menurun atau `time.elapsed` yang mundur
  (restart, `flush_stats`) dianggap reset: deltanya adalah nilai saat ini, tidak pernah negatif. Pembacaan yang lebih
  tua dari 10 menit menjadi baseline baru.
- Persentil waktu respons memerlukan `extended-statistics: yes` (dikelola di Opsi); tanpa itu `extended_ok` bernilai
  false dan field persentil bernilai 0/null. Klien live memerlukan Unbound yang mencetak alamat klien di
  `dump_requestlist`; build standar tidak melakukannya, sehingga dilaporkan `available:false`.
- `GET /api/stats/stream` (SSE) memerlukan nginx `proxy_buffering off` (aplikasi juga mengirim `X-Accel-Buffering: no`);
  heartbeat `ping` setiap 15 detik.
- Mode dev (`--dev`) tidak memakai timer: server mengambil sampel Unbound simulasi sekali per menit di dalam proses.
- Reset statistik (`POST /api/stats/reset`, noc/superuser, frasa ketik `RESET STATISTIK`) menjalankan
  `unbound-control flush_stats` dan tetap menyimpan riwayat. Dengan `"history": true` (khusus superuser) semua
  sampel dan rollup grafik juga dihapus; tindakan ini tidak dapat dibatalkan, jadi ekspor CSV dulu bila perlu.
- Grafik yasuradns tidak memakai Munin dan `install.sh` tidak memasangnya.

### Layar pemantauan (UI M6)

- **Dashboard** (`/`): kartu status/uptime Unbound, QPS, diblokir (24 jam), dan entri blocklist; lalu baris pantauan
  cepat berisi *Sumber daya server* (CPU, RSS, disk, load) dan *Statistik server* (total
  query 24 jam, rasio cache hit, donut diizinkan/diblokir); lalu grafik query 24 jam, grafik CPU/memori 24 jam, status konfigurasi, dan aktivitas
  terbaru. Jika Unbound atau sampler tidak dapat dibaca, kartu menampilkan **"tidak tersedia"** beserta alasan
  degraded, tidak pernah 0.
- **Statistik** (`/statistics`, juga menggantikan menu "Grafik" lama): pemilih rentang 1j/24j/7h/30h/1t, kotak total
  query, donut diizinkan/diblokir, performa cache, waktu respons p50/p95/p99, CPU/RSS, klien live, tabel tipe query dan
  rcode, ekspor CSV, serta reset (noc/superuser, frasa ketik `RESET STATISTIK`; menghapus counter live Unbound;
  superuser dapat memilih *Hapus juga riwayat grafik*). Angka live berasal dari `/api/stats/stream`; jika stream terputus, halaman menyambung
  ulang dengan backoff dan melakukan polling ke `/api/stats`. Grafik memakai uPlot/SVG yang dibundel (tanpa CDN).
  Celah pada garis berarti Unbound tidak dapat dibaca pada saat itu. Waktu respons menampilkan "Extended-statistics
  tidak aktif" sampai `extended-statistics: yes` diterapkan (Opsi). Klien live menampilkan "tidak tersedia" pada build
  Unbound standar yang tidak mencantumkan alamat klien di `dump_requestlist`.
- **Permintaan** (`/requests`): snapshot permintaan yang sedang diproses yang diperbarui otomatis, ditambah tail query
  live yang harus diaktifkan secara eksplisit.
- **Aktivitas** (`/activity`): timeline gabungan event/audit/job dengan filter jenis dan "Muat lebih banyak" (paginasi
  cursor); baris job membuka log job.
- Riwayat kosong tepat setelah instalasi adalah hal wajar: menit pertama sampler hanya menjadi baseline, sehingga grafik
  menampilkan "Tidak ada data pada rentang ini" sampai ada sampel kedua.

### Log query DNS (tail live Permintaan)

Log query DNS **nonaktif secara bawaan** untuk menghemat disk (Opsi → *Log query DNS*, memerlukan restart Unbound;
kunci pengaturannya tetap `query_streaming_enabled`). Saat aktif, Unbound
mencatat **satu baris per query** ke `/var/log/yasuradns-queries.log` (dibuat lebih dulu oleh installer, dimiliki
`unbound`), artinya satu penulisan disk per query; pada resolver yang sibuk ini berarti I/O dan pertumbuhan log yang
signifikan. Ukuran file dibatasi 32 MiB: helper memeriksanya tiap menit dan mengosongkannya bila melewati batas,
baik halaman Permintaan dibuka maupun tidak. Biarkan nonaktif kecuali sedang debugging. UI tidak pernah mengarang baris: saat nonaktif, UI menampilkan penjelasan dan tautan ke Opsi; saat aktif,
pengguna harus menekan "Mulai live", maksimal 200 baris disimpan, dan tampilan dapat dijeda. Jika file log tidak ada,
stream melaporkan `query_log_missing`.

### Ringkasan retensi

Sampel mentah per menit 7 hari (<= 10.080 baris), rollup 1 menit 30 hari (<= 43.200), rollup 1 jam 1 tahun
(<= 8.760).
