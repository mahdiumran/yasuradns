import { useEffect, useState } from "react";
import { Save } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Switch } from "../ui/switch";
import { isEnabled } from "./optionsUtils";
import { SmartDNSUpstreams } from "./SmartDNSUpstreams";

type Options = Record<string, string>;

const SWITCHES = [
  ["smartdns_dualstack", "Pilih IPv4/IPv6 tercepat", "Hanya keluarga IP yang lebih cepat yang dijawab."],
  ["smartdns_prefetch", "Prefetch domain", "Perbarui cache sebelum habis; query ke upstream bertambah."],
  ["smartdns_serve_expired", "Jawab dari cache kedaluwarsa", "Jawaban lama dikirim dulu sambil mencari yang baru."],
  ["smartdns_cache_persist", "Simpan cache ke disk", "Cache tetap ada setelah SmartDNS atau server restart."],
  ["smartdns_block_https", "Kosongkan record HTTPS (tipe 65)", "Browser memakai IP hasil ukur, bukan petunjuk dari CDN."],
] as const;

const FIELDS = [
  ["smartdns_speed_check", "Cara ukur kecepatan", "ping,tcp:80,tcp:443", "ping, tcp:port, atau none untuk mematikan."],
  ["smartdns_cache_size", "Ukuran cache (jumlah domain)", "32768", "-1 = otomatis sesuai RAM, 0 = tanpa cache."],
  ["smartdns_max_ips", "Maksimal IP per jawaban", "Tanpa batas", "1–16."],
  ["smartdns_ecs", "EDNS client subnet", "203.0.113.0/24", "Prefix publik jaringan Anda, agar CDN memilih lokasi terdekat."],
  ["smartdns_ttl_min", "TTL minimum (detik)", "Ikuti upstream", ""],
  ["smartdns_ttl_max", "TTL maksimum (detik)", "Ikuti upstream", ""],
  ["smartdns_ttl_reply_max", "TTL maksimum ke klien (detik)", "Ikuti cache", "Lebih kecil = pindah ke IP tercepat lebih cepat."],
  ["smartdns_expired_ttl", "Umur cache kedaluwarsa (detik)", "Bawaan SmartDNS", "Berapa lama jawaban lama masih boleh dipakai."],
  ["smartdns_expired_reply_ttl", "TTL jawaban kedaluwarsa (detik)", "Bawaan SmartDNS", ""],
] as const;

const pick = (options: Options): Options => Object.fromEntries(Object.entries(options).filter(([k]) => k.startsWith("smartdns_")));

export function SmartDNSCard({ options, running, disabled, onSave }: { options: Options; running: boolean; disabled: boolean; onSave: (patch: Options) => Promise<void> }) {
  const saved = JSON.stringify(pick(options));
  const [form, setForm] = useState<Options>(() => pick(options));
  // Reload only when the saved values change, so other cards do not wipe this form.
  useEffect(() => { setForm(JSON.parse(saved) as Options); }, [saved]);
  const set = (key: string, value: string) => setForm((current) => ({ ...current, [key]: value }));
  const on = isEnabled(form.smartdns_enabled);
  const all = form.smartdns_mode === "all";
  const dirty = JSON.stringify(form) !== saved;

  return (
    <Card>
      <CardHeader
        title="SmartDNS"
        description="Mengukur kecepatan tiap IP jawaban lalu memilih yang tercepat dari server ini. Blocklist, whitelist, dan SafeSearch tetap berlaku."
        action={<Badge tone={running ? "success" : "neutral"}>{running ? "Berjalan" : "Tidak berjalan"}</Badge>}
      />
      <CardBody>
        <div className="dns-option-row">
          <strong>Aktifkan SmartDNS</strong>
          <Switch checked={on} disabled={disabled} label="Aktifkan SmartDNS" onChange={(v) => set("smartdns_enabled", v ? "yes" : "no")} />
        </div>
        {on && <>
          <div>
            <label className="label" htmlFor="smartdns-mode">Dipakai untuk</label>
            <select id="smartdns-mode" className="input" value={form.smartdns_mode} disabled={disabled} onChange={(e) => set("smartdns_mode", e.target.value)}>
              <option value="domains">Domain tertentu saja (disarankan)</option>
              <option value="all">Semua domain, sebagai resolver utama</option>
            </select>
          </div>
          {all && <p className="alert alert-warning">Validasi DNSSEC mati selama mode ini aktif, karena jawaban SmartDNS tidak membawa tanda tangan. Menu Resolver harus kosong.</p>}
          <div className="dns-form-grid">
            {!all && <div>
              <label className="label" htmlFor="smartdns-domains">Domain (satu per baris)</label>
              <textarea id="smartdns-domains" className="input dns-textarea mono" rows={5} placeholder={"tiktok.com\ntiktokv.com\ntiktokcdn.com"} value={form.smartdns_domains} disabled={disabled} onChange={(e) => set("smartdns_domains", e.target.value)} />
              <span className="hint">Subdomain ikut otomatis. Domain ini tidak divalidasi DNSSEC.</span>
            </div>}
            <div>
              <label className="label" htmlFor="smartdns-servers">Server upstream (satu per baris)</label>
              <textarea id="smartdns-servers" className="input dns-textarea mono" rows={5} placeholder={"1.1.1.1:53\n8.8.8.8:53\ntls://9.9.9.9:853#dns.quad9.net"} value={form.smartdns_servers} disabled={disabled} onChange={(e) => set("smartdns_servers", e.target.value)} />
              <span className="hint">Format ip:port atau tls://ip:port#nama-host. Juga https://, quic://, tcp://. Baris server dari smartdns.conf bisa ditempel langsung.</span>
            </div>
          </div>
          <SmartDNSUpstreams servers={form.smartdns_servers ?? ""} auto={isEnabled(options.smartdns_enabled)} disabled={disabled} />
          <div className="dns-form-grid">
            <div>
              <label className="label" htmlFor="smartdns-response">Mode jawaban</label>
              <select id="smartdns-response" className="input" value={form.smartdns_response_mode} disabled={disabled} onChange={(e) => set("smartdns_response_mode", e.target.value)}>
                <option value="first-ping">Seimbang: IP pertama yang membalas ping</option>
                <option value="fastest-ip">IP tercepat (query pertama lebih lama)</option>
                <option value="fastest-response">Jawaban DNS tercepat</option>
              </select>
            </div>
            {FIELDS.map(([key, label, placeholder, hint]) => <div key={key}>
              <label className="label" htmlFor={key}>{label}</label>
              <Input id={key} placeholder={placeholder} value={form[key] ?? ""} disabled={disabled} onChange={(e) => set(key, e.target.value)} />
              {hint && <span className="hint">{hint}</span>}
            </div>)}
          </div>
          <div className="dns-option-grid">
            {SWITCHES.map(([key, label, hint]) => <div className="dns-option-row" key={key}>
              <span><strong>{label}</strong><small>{hint}</small></span>
              <Switch checked={isEnabled(form[key])} disabled={disabled} label={label} onChange={(v) => set(key, v ? "yes" : "no")} />
            </div>)}
          </div>
          <div>
            <label className="label" htmlFor="smartdns-extra">Konfigurasi tambahan (opsional)</label>
            <textarea id="smartdns-extra" className="input dns-textarea mono" rows={6} spellCheck={false} placeholder={"ip-alias 198.51.100.0/24 203.0.113.5,203.0.113.6\ndomain-rules /example.com/ -no-ip-alias\ncname /-.example.com/example.com.cdn.example.net"} value={form.smartdns_extra ?? ""} disabled={disabled} onChange={(e) => set("smartdns_extra", e.target.value)} />
            <span className="hint">Aturan jawaban SmartDNS, satu per baris: ip-alias, ip-set, ip-rules, domain-set, domain-rules, cname, address, dan sejenisnya. Berkas daftar harus ada di /etc/smartdns/ di server.</span>
          </div>
        </>}
        <Button className="dns-form-actions" disabled={disabled || !dirty} onClick={() => void onSave(form)}><Save size={15} /> Simpan SmartDNS</Button>
      </CardBody>
    </Card>
  );
}
