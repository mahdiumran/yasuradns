# Panduan panel YasuraDNS

## Panduan harian

Hampir semua perubahan tersimpan sebagai **draft** dan baru berlaku setelah
diterapkan di **Maintenance**.

### Menambah client

1. Buka **Clients**, klik **Tambah CIDR** (atau **Tempel massal** untuk banyak
   alamat), lalu isi misalnya `10.10.0.0/16`.
2. Klik **Simpan draft**.
3. Terapkan (lihat *Menerapkan perubahan*).

Hanya alamat di daftar ini yang dapat memakai DNS server. Jika muncul
*Konfirmasi risiko lockout*, alamat Anda sendiri tidak tercakup; periksa lagi
sebelum melanjutkan.

### Mengizinkan atau memblokir domain

- **Whitelist**: isi domain lalu klik **Tambah domain**. Domain dan semua
  subdomainnya selalu diizinkan.
- **Blacklist**: isi domain lalu klik **Tambah** untuk memblokirnya.

Entri langsung masuk ke draft, tanpa tombol simpan. Setelah itu terapkan.
Blacklist mulai memblokir beberapa saat setelah penerapan, begitu job pembaruan
blocklist yang berjalan otomatis selesai.

### Menerapkan perubahan

1. Klik **Tinjau & terapkan** di bilah kuning bagian atas, atau buka
   **Maintenance**.
2. Periksa daftar perubahan. *Buang* membatalkan seluruh draft.
3. Klik **Terapkan perubahan** lalu tunggu status **Berhasil**. Jika gagal,
   konfigurasi sebelumnya dipulihkan otomatis.

### Memperbarui blocklist Komdigi

Buka **Maintenance → Update Blacklist**. Prosesnya beberapa menit dan lognya
tampil langsung. Tidak perlu menerapkan apa pun setelahnya. Jumlah domain yang
tidak berubah berarti daftar Komdigi memang belum berubah.

### Memeriksa keluhan pelanggan

- **DB Trust+**: isi domain lalu klik **Periksa** untuk mengetahui apakah domain
  itu diblokir dan oleh daftar mana.
- **Inspector**: melihat jawaban DNS yang diberikan server untuk sebuah domain.
- **Dashboard** dan **Statistik**: memastikan Unbound aktif serta melihat jumlah
  query dan waktu respons.

## Alur konfigurasi

Clients, Lamanlabuh, Whitelist/Blacklist, Forwarder, Resolver, Hosts, dan Opsi
memakai tiga langkah yang sama. Layanan DNS tidak berubah sebelum langkah 3.

1. **Simpan draft.** Perubahan disimpan, belum dipakai. Bilah di bagian atas
   menampilkan jumlah perubahan yang tertunda.
2. **Tinjau.** Maintenance menampilkan baris yang berubah dibanding konfigurasi
   di server, dan apakah Unbound perlu *reload* atau *restart*.
3. **Terapkan.** Konfigurasi divalidasi, dicadangkan, dipasang, lalu diuji. Jika
   ada langkah yang gagal, konfigurasi lama dipulihkan dan statusnya menjadi
   `Gagal (dikembalikan)`.

*Restart* menghentikan DNS sesaat dan mengosongkan cache, jadi lakukan di jam
sepi. Setiap penerapan yang berhasil tersimpan di **Riwayat konfigurasi**;
superuser dapat menerapkan ulang versi lama dari sana.

## Opsi DNS

- **SafeSearch** memaksa hasil pencarian aman di mesin pencari yang didukung.
- **DNSSEC permisif** membuat jawaban yang gagal validasi DNSSEC tetap dikirim.
  Berguna saat sebuah domain salah tanda tangan, tetapi melemahkan perlindungan.
- **Auth-zone root lokal** menyimpan salinan zona root di server; bila
  penyalinan gagal, server kembali ke cara biasa.
- **Log query DNS** nonaktif secara bawaan untuk menghemat disk. Aktifkan hanya
  saat menelusuri masalah; ukurannya dibatasi 32 MB. Hasilnya tampil di
  **Permintaan** setelah menekan *Mulai live*.
- **TProxy** mengalihkan query DNS pelanggan yang menuju server lain (port 53) ke
  server ini. Terapkan ulang dari panel bila statusnya melaporkan *drift*.
- **Bloomfilter** memakai memori sekitar dua kali ukuran yang diisi (`256m`
  menjadi sekitar 512 MB). Zona manual dapat disunting; zona yang terdeteksi
  otomatis hanya dapat dihapus.

### SmartDNS

SmartDNS mengukur kecepatan setiap alamat IP jawaban dari server ini, lalu
memilih yang tercepat. Nonaktif secara bawaan.

1. Buka menu **SmartDNS** di grup **Jaringan**, lalu nyalakan sakelarnya.
2. Pilih pemakaiannya:
   - **Domain tertentu saja** (disarankan): isi domainnya, misalnya
     `tiktok.com`, `tiktokv.com`, dan `tiktokcdn.com`. Subdomain ikut otomatis.
   - **Semua domain**: SmartDNS menjadi resolver utama. Validasi DNSSEC mati
     selama mode ini aktif, dan menu **Resolver** harus kosong.
3. Isi server upstream dengan format `ip:port`, misalnya `1.1.1.1:53`. Bisa juga
   `tls://9.9.9.9:853#dns.quad9.net` atau `https://dns.google/dns-query`. Baris
   `server` dan `server-tls` dari berkas `smartdns.conf` bisa ditempel langsung.
4. Tekan **Cek upstream** untuk melihat server mana yang bisa dijangkau dan
   latensinya. Cek ini juga jalan sendiri saat halaman dibuka. Server `quic://`
   belum bisa dicek dari panel.
5. Tekan **Simpan SmartDNS**, lalu **Terapkan**.

Yang perlu diketahui:

- Blocklist, whitelist, Lamanlabuh, dan SafeSearch tetap berlaku.
- Domain SmartDNS otomatis diteruskan ke SmartDNS dan tampil terkunci di menu
  **Forwarder**. Domain yang sama tidak boleh ditambahkan lagi di sana.
- SmartDNS memilih alamat IP tujuan, bukan jalur internetnya. Hasil ukurnya
  berlaku dari server DNS, jadi paling berguna bila server dan pelanggan memakai
  jalur internet yang sama.
- Selama dipakai untuk semua domain, sakelar DNSSEC di **Opsi** terkunci mati.
- Bila dipakai untuk semua domain, SmartDNS tampil sebagai baris terkunci
  `127.0.0.1:6053` di menu **Resolver**, dan resolver lain harus dihapus.
- Menu **Upstream SmartDNS** di grup **Monitor** menampilkan server yang sedang
  dipakai, dicek tiap menit: status, latensi, dan ketersediaan 24 jam terakhir.
- **Ganti IP CDN** mengganti jawaban dari jaringan CDN tertentu dengan IP pilihan
  Anda, lalu SmartDNS memakai yang tercepat. Domain yang bermasalah dengan
  penggantian ini dimasukkan ke **Domain tanpa penggantian IP**.
- **Edit config langsung** membuka isi `smartdns.conf`. Semua opsi SmartDNS yang
  cocok untuk panel bisa dipakai, dan config lama bisa ditempel utuh. Baris
  `bind`, log, audit, dan plugin diabaikan karena diatur panel. Berkas yang
  dirujuk (`-file`, `conf-file`) harus disalin dulu ke `/etc/smartdns/` di server.
- Saat **Edit config langsung** aktif, isian formulir tidak dipakai, kecuali
  sakelar, pilihan pemakaian, dan kedua daftar domain.
- **IP tercepat** menunggu semua hasil ukur sehingga query pertama lebih lama;
  **Seimbang** cocok untuk kebanyakan jaringan.
- Bila SmartDNS mati, server kembali mencari jawaban sendiri.

## Pemantauan

- **Dashboard**: status Unbound, query per detik, jumlah diblokir, isi blocklist,
  serta CPU, memori, dan disk server.
- **Statistik**: grafik 1 jam sampai 1 tahun, tipe query, waktu respons, dan
  ekspor CSV.
- **Permintaan**: query yang sedang diproses.
- **Aktivitas**: riwayat kejadian, audit, dan job beserta lognya.

"Tidak tersedia" berarti data tidak dapat dibaca saat itu, bukan nol. Celah pada
grafik berarti Unbound tidak dapat dibaca pada menit tersebut. Grafik yang kosong
tepat setelah pemasangan adalah wajar; data pertama muncul setelah beberapa menit.

**Reset statistik** (superuser dan noc) mengosongkan angka live. Superuser juga
dapat memilih *Hapus juga riwayat grafik*; ini tidak dapat dibatalkan, jadi ekspor
CSV dulu bila perlu.

## Maintenance

| Aksi | Siapa | Kegunaan |
|---|---|---|
| Reload Unbound | superuser, noc | Memuat ulang konfigurasi tanpa memutus DNS. |
| Restart Unbound | superuser, noc | Bila DNS bermasalah; DNS terhenti sesaat. |
| Update Blacklist | superuser, noc | Mengambil daftar blokir terbaru. |
| Restart SmartDNS | superuser, noc | Menjalankan ulang SmartDNS; sementara itu DNS tetap menjawab lewat Unbound. |
| Hapus Cache SmartDNS | superuser, noc | Membuang jawaban tersimpan agar IP tercepat diukur ulang. |
| Hapus Log SmartDNS | superuser, noc | Mengosongkan log layanan SmartDNS. |
| Hapus Log & Statistik | superuser | Mengosongkan log query, log job, dan statistik; Audit tetap ada. |
| Pembaruan panel | superuser | Memasang versi panel terbaru. |
| Reset ke Default | superuser | Mengembalikan konfigurasi DNS ke bawaan. |
| Reboot Server | superuser | Menyalakan ulang seluruh server; DNS berhenti selama boot. |

**Reset ke Default** menghapus whitelist, blacklist, sumber blocklist, forwarder,
resolver, hosts, opsi, dan Lamanlabuh. Pengguna, 2FA, port, fail2ban, Clients,
dan TProxy dipertahankan. Kondisi sebelumnya dapat dipulihkan dari **Riwayat
konfigurasi**.

### Pembaruan panel

1. Buka **Maintenance → Pembaruan panel**. Klik **Cek pembaruan** bila perlu.
2. Baca catatan rilisnya, klik **Perbarui**, lalu ketik `UPDATE`.
3. Panel terputus selama pemasangan dan halaman dimuat ulang otomatis. DNS tetap
   berjalan. Bila Unbound ikut diperbarui, pemasangan butuh beberapa menit dan DNS
   terputus sekitar 2 detik di akhir, jadi lakukan di jam sepi.

Pembaruan ditolak selama ada proses lain yang berjalan. Bila versi baru tidak
sehat, versi lama beserta datanya dipulihkan otomatis dan penyebabnya ditampilkan.

Bila tertulis "Build ini tidak berasal dari rilis GitHub", panel dipasang dari git
clone dan tombolnya nonaktif. Minta administrator server memasang paket rilis
sekali; akun, konfigurasi, dan data tidak hilang. Sesudah itu pembaruan cukup dari
halaman ini.

## Pengguna dan peran

| Kemampuan | superuser | noc | viewer |
|---|---|---|---|
| Melihat dashboard, statistik, dan konfigurasi | ya | ya | ya |
| Mengubah dan menerapkan konfigurasi DNS | ya | ya | tidak |
| Reload/Restart Unbound, Update Blacklist | ya | ya | tidak |
| Hapus log dan statistik, reset, reboot, pembaruan panel, terapkan versi lama | ya | tidak | tidak |
| Pengguna, Keamanan, Audit | ya | tidak | tidak |

Menonaktifkan pengguna atau mereset kata sandinya langsung mengeluarkan pengguna
tersebut dari panel.

### Autentikasi dua faktor (2FA)

1. Buka **Akun → Aktifkan 2FA**.
2. Pindai kode QR dengan Google Authenticator, Bitwarden, atau aplikasi sejenis.
   Bila tidak bisa memindai, ketik kunci manualnya.
3. Masukkan 6 digit dari aplikasi; boleh dengan spasi.
4. Simpan 10 kode pemulihan. Kode ini hanya ditampilkan sekali.

Kode ditolak? Pastikan jam ponsel diatur otomatis dan hapus entri YasuraDNS lama
di aplikasi. Kunci yang sama ditampilkan lagi selama 15 menit bila halaman dibuka
ulang, sehingga dua aplikasi dapat didaftarkan.

Ponsel hilang? Masuk dengan salah satu kode pemulihan, nonaktifkan 2FA, lalu
daftarkan ponsel baru. Bila kode pemulihan juga hilang, hubungi admin server.

## Keamanan

- **Lockout login**: 5 kali gagal login dalam 15 menit mengunci alamat IP
  tersebut. Klik **Buka** untuk membuka kuncinya.
- **Fail2ban** melindungi SSH. IP yang diblokir dapat di-unban, dan IP kantor
  dapat dimasukkan ke whitelist.
- **Port layanan** mengubah port web atau SSH. Buka port baru di firewall lebih
  dulu. Setelah port web berubah, alamat panel ikut berubah.

## Bila ada masalah

| Gejala | Yang dilakukan |
|---|---|
| Satu domain tidak bisa dibuka | Periksa di **DB Trust+** dan **Inspector**; bila salah blokir, tambahkan ke **Whitelist** lalu terapkan. |
| Pelanggan tertentu tidak bisa memakai DNS | Pastikan alamatnya ada di **Clients** dan sudah diterapkan. |
| Semua DNS bermasalah | Lihat status Unbound di **Dashboard**, lalu coba **Restart Unbound**. |
| Penerapan gagal | Baca log job-nya; konfigurasi lama tetap aktif. Perbaiki draft atau klik *Buang*. |
| Update blocklist gagal | Daftar lama tetap dipakai. Lihat lognya di **Aktivitas**, lalu coba lagi. |
