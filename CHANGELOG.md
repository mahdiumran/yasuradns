# Changelog

Perubahan penting YasuraDNS per versi. Nomor versi mengikuti tag rilis `vX.Y.Z`;
bagian versi yang sama tampil sebagai catatan rilis di GitHub dan di panel.

## [3.0.1] - 2027-01-02

### Diubah
- Forwarder menampilkan domain yang ditangani SmartDNS sebagai baris terkunci.
- Menambahkan domain itu lagi di Forwarder langsung ditolak dengan penjelasan.

## [3.0.0] - 2027-01-02

### Perlu diperhatikan sebelum update
- Engine Unbound dibuat ulang. DNS tetap melayani selama proses, lalu terputus
  sekitar 2 detik saat Unbound dimulai ulang. Lakukan di jam sepi.
- Panel tidak bisa dibuka selama pemasangan, beberapa menit di VPS kecil.
- Server butuh internet untuk mengunduh source Unbound dan SmartDNS.
- Konfigurasi, akun, dan data tetap dipakai. SmartDNS nonaktif sampai dinyalakan.

### Baru
- SmartDNS opsional di belakang Unbound, untuk semua domain atau domain tertentu.
  Bila SmartDNS mati, Unbound menjawab sendiri.
- Menu SmartDNS: atur lewat formulir atau sunting `smartdns.conf` langsung.
- Penggantian alamat IP CDN, dengan daftar domain yang dikecualikan (no-alias).
- Menu Upstream SmartDNS: ketersediaan tiap upstream dicek setiap menit, dengan
  riwayat 24 jam.
- Maintenance: restart SmartDNS, bersihkan cache, dan bersihkan log SmartDNS.
- Status TProxy memberi peringatan bila setelan kernel `src_valid_mark=1` membuat
  query yang dibelokkan terbuang.

### Diubah
- Alamat DNS di Forwarder dan Resolver ditulis `ip:port`, misalnya `1.1.1.1:53`.
- Resolver menampilkan SmartDNS, dan DNSSEC dikunci nonaktif, selama SmartDNS
  melayani semua domain.
- Menyimpan draft memberi tahu bila tidak ada yang perlu diterapkan.
- `install.sh` membuat ulang Unbound bila versi atau patch engine berubah. Bila
  build gagal, engine lama tetap dipakai.

### Diperbaiki
- Domain terblokir yang ditanya tipe `HTTPS`, `MX`, atau `AAAA` tanpa laman labuh
  IPv6 mendapat paket rusak. Sekarang dijawab kosong dengan benar.

## [2.0.2] - 2026-12-28

### Diubah
- Kotak edit whitelist dan blacklist setinggi isinya.
- IP terblokir dan setelan jail Fail2ban memakai kartu selebar halaman.
- IP terkunci, IP terblokir, dan zona bloomfilter tampil lima baris per halaman.

## [2.0.1] - 2026-12-28

### Diperbaiki
- Pemasangan di server dengan nama host lebih dari 64 karakter.

[3.0.1]: https://github.com/mahdiumran/yasuradns/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/mahdiumran/yasuradns/compare/v2.0.2...v3.0.0
[2.0.2]: https://github.com/mahdiumran/yasuradns/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/mahdiumran/yasuradns/releases/tag/v2.0.1
