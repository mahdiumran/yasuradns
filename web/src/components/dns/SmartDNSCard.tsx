import { useEffect, useState } from "react";
import { Save } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Switch } from "../ui/switch";
import { api } from "../../lib/api";
import { getOptionError, isEnabled } from "./optionsUtils";
import { SmartDNSEditor } from "./SmartDNSEditor";
import { SmartDNSNoAlias } from "./SmartDNSNoAlias";
import { SmartDNSUpstreams } from "./SmartDNSUpstreams";

type Options = Record<string, string>;

const SWITCHES = [
  ["smartdns_dualstack", "Pilih IPv4/IPv6 tercepat", "Hanya keluarga IP yang lebih cepat yang dijawab."],
  ["smartdns_prefetch", "Prefetch domain", "Perbarui cache sebelum habis; query ke upstream bertambah."],
  ["smartdns_serve_expired", "Jawab dari cache kedaluwarsa", "Jawaban lama dikirim dulu sambil mencari yang baru."],
  ["smartdns_cache_persist", "Simpan cache ke disk", "Cache tetap ada setelah SmartDNS atau server restart."],
  ["smartdns_block_https", "Kosongkan record HTTPS (tipe 65)", "Browser memakai IP hasil ukur, bukan petunjuk dari CDN."],
] as const;

const TIMES: Choice[] = [["60", "1 menit"], ["300", "5 menit"], ["600", "10 menit"], ["3600", "1 jam"]];
type Choice = readonly [value: string, label: string];
// Anything not listed here can still be set with "Edit config langsung".
const CHOICES: { key: string; label: string; hint?: string; options: Choice[] }[] = [
  { key: "smartdns_response_mode", label: "Mode jawaban", options: [["first-ping", "Seimbang: IP pertama yang membalas ping"], ["fastest-ip", "IP tercepat (query pertama lebih lama)"], ["fastest-response", "Jawaban DNS tercepat"]] },
  { key: "smartdns_speed_check", label: "Cara ukur kecepatan", options: [["ping,tcp:80,tcp:443", "Ping, lalu TCP 80 dan 443 (bawaan)"], ["ping,tcp:443", "Ping, lalu TCP 443"], ["tcp:443,ping", "TCP 443, lalu ping"], ["tcp:443,tcp:80", "TCP 443, lalu TCP 80"], ["ping", "Ping saja"], ["tcp:443", "TCP 443 saja"], ["none", "Jangan ukur"]] },
  { key: "smartdns_cache_size", label: "Ukuran cache", options: [["-1", "Otomatis sesuai RAM"], ["0", "Tanpa cache"], ["8192", "8.192 domain"], ["32768", "32.768 domain (bawaan)"], ["131072", "131.072 domain"], ["524288", "524.288 domain"]] },
  { key: "smartdns_max_ips", label: "Maksimal IP per jawaban", options: [["", "Bawaan SmartDNS (8)"], ["1", "1 IP"], ["2", "2 IP"], ["3", "3 IP"], ["5", "5 IP"]] },
  { key: "smartdns_ttl_min", label: "TTL minimum", options: [["", "Ikuti upstream"], ...TIMES] },
  { key: "smartdns_ttl_max", label: "TTL maksimum", options: [["", "Ikuti upstream"], ...TIMES, ["86400", "1 hari"]] },
  { key: "smartdns_ttl_reply_max", label: "TTL maksimum ke klien", hint: "Lebih kecil = pindah ke IP tercepat lebih cepat.", options: [["", "Ikuti cache"], ["30", "30 detik"], ...TIMES] },
  { key: "smartdns_expired_ttl", label: "Umur cache kedaluwarsa", hint: "Berapa lama jawaban lama masih boleh dipakai.", options: [["", "Bawaan SmartDNS"], ["3600", "1 jam"], ["21600", "6 jam"], ["86400", "1 hari"], ["259200", "3 hari"], ["604800", "7 hari"]] },
  { key: "smartdns_expired_reply_ttl", label: "TTL jawaban kedaluwarsa", options: [["", "Bawaan SmartDNS"], ["3", "3 detik"], ["10", "10 detik"], ["30", "30 detik"], ["60", "1 menit"]] },
];

const pick = (options: Options): Options => Object.fromEntries(Object.entries(options).filter(([k]) => k.startsWith("smartdns_")));

export function SmartDNSCard({ options, running, disabled, onSave }: { options: Options; running: boolean; disabled: boolean; onSave: (patch: Options) => Promise<void> }) {
  const saved = JSON.stringify(pick(options));
  const [form, setForm] = useState<Options>(() => pick(options));
  // Reload only when the saved values change, so other cards do not wipe this form.
  useEffect(() => { setForm(JSON.parse(saved) as Options); }, [saved]);
  const set = (key: string, value: string) => setForm((current) => ({ ...current, [key]: value }));
  const on = isEnabled(form.smartdns_enabled);
  const all = form.smartdns_mode === "all";
  const raw = form.smartdns_editor === "raw";
  const dirty = JSON.stringify(form) !== saved;
  const [error, setError] = useState("");
  // Copies the form into the editor; asks first when that replaces own edits.
  const openEditor = async (refill: boolean) => {
    setError("");
    if (!refill && form.smartdns_config) { set("smartdns_editor", "raw"); return; }
    if (refill && form.smartdns_config && !window.confirm("Ganti isi config dengan hasil dari formulir?")) return;
    try {
      const { config } = await api<{ config: string }>("/api/smartdns/preview", { method: "POST", body: JSON.stringify({ options: form }) });
      setForm((current) => ({ ...current, smartdns_editor: "raw", smartdns_config: config }));
    } catch (e) { setError(getOptionError(e)); }
  };

  return (
    <Card>
      <CardHeader
        title="Pengaturan SmartDNS"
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
          <div>
            {!all && <div>
              <label className="label" htmlFor="smartdns-domains">Domain (satu per baris)</label>
              <textarea id="smartdns-domains" className="input dns-textarea mono" rows={5} placeholder={"tiktok.com\ntiktokv.com\ntiktokcdn.com"} value={form.smartdns_domains} disabled={disabled} onChange={(e) => set("smartdns_domains", e.target.value)} />
              <span className="hint">Subdomain ikut otomatis. Domain ini tidak divalidasi DNSSEC.</span>
            </div>}
          </div>
          <div className="segmented" role="group" aria-label="Cara mengatur SmartDNS">
            <button type="button" className="btn btn-sm" aria-pressed={!raw} disabled={disabled} onClick={() => set("smartdns_editor", "form")}>Formulir</button>
            <button type="button" className="btn btn-sm" aria-pressed={raw} disabled={disabled} onClick={() => void openEditor(false)}>Edit config langsung</button>
          </div>
          {error && <div className="field-error" role="alert">{error}</div>}
          {raw ? <>
            <SmartDNSEditor value={form.smartdns_config ?? ""} disabled={disabled} onChange={(v) => set("smartdns_config", v)} onRefill={() => void openEditor(true)} />
            <SmartDNSUpstreams key="raw" source={{ config: form.smartdns_config ?? "" }} auto={isEnabled(options.smartdns_enabled) && options.smartdns_editor === "raw"} disabled={disabled} />
          </> : <>
          <div>
            <div>
              <label className="label" htmlFor="smartdns-servers">Server upstream (satu per baris)</label>
              <textarea id="smartdns-servers" className="input dns-textarea mono" rows={5} placeholder={"1.1.1.1:53\n8.8.8.8:53\ntls://9.9.9.9:853#dns.quad9.net"} value={form.smartdns_servers} disabled={disabled} onChange={(e) => set("smartdns_servers", e.target.value)} />
              <span className="hint">Format ip:port atau tls://ip:port#nama-host. Juga https://, quic://, tcp://. Baris server dari smartdns.conf bisa ditempel langsung.</span>
            </div>
          </div>
          <SmartDNSUpstreams source={{ servers: form.smartdns_servers ?? "" }} key="form" auto={isEnabled(options.smartdns_enabled) && options.smartdns_editor !== "raw"} disabled={disabled} />
          <div className="dns-form-grid">
            {CHOICES.map(({ key, label, hint, options: choices }) => {
              const value = form[key] ?? "";
              return <div key={key}>
                <label className="label" htmlFor={key}>{label}</label>
                <select id={key} className="input" value={value} disabled={disabled} onChange={(e) => set(key, e.target.value)}>
                  {!choices.some(([v]) => v === value) && <option value={value}>{value}</option>}
                  {choices.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
                </select>
                {hint && <span className="hint">{hint}</span>}
              </div>;
            })}
            <div>
              <label className="label" htmlFor="smartdns_ecs">EDNS client subnet (opsional)</label>
              <Input id="smartdns_ecs" mono placeholder="203.0.113.0/24" value={form.smartdns_ecs ?? ""} disabled={disabled} onChange={(e) => set("smartdns_ecs", e.target.value)} />
              <span className="hint">Prefix publik jaringan Anda, agar CDN memilih lokasi terdekat.</span>
            </div>
          </div>
          <div className="dns-option-grid">
            {SWITCHES.map(([key, label, hint]) => <div className="dns-option-row" key={key}>
              <span><strong>{label}</strong><small>{hint}</small></span>
              <Switch checked={isEnabled(form[key])} disabled={disabled} label={label} onChange={(v) => set(key, v ? "yes" : "no")} />
            </div>)}
          </div>
          <div className="dns-form-grid">
            <div>
              <label className="label" htmlFor="smartdns-alias-from">Ganti IP CDN: jaringan asal (opsional)</label>
              <textarea id="smartdns-alias-from" className="input dns-textarea mono" rows={4} placeholder={"198.51.100.0/24\n2001:db8:1::/48"} value={form.smartdns_alias_from ?? ""} disabled={disabled} onChange={(e) => set("smartdns_alias_from", e.target.value)} />
              <span className="hint">Jawaban yang IP-nya ada di jaringan ini akan diganti.</span>
            </div>
            <div>
              <label className="label" htmlFor="smartdns-alias-to">Ganti IP CDN: IP pengganti</label>
              <textarea id="smartdns-alias-to" className="input dns-textarea mono" rows={4} placeholder={"203.0.113.5\n203.0.113.6"} value={form.smartdns_alias_to ?? ""} disabled={disabled} onChange={(e) => set("smartdns_alias_to", e.target.value)} />
              <span className="hint">Yang tercepat dipilih otomatis. Maksimal 16 IPv4 dan 16 IPv6.</span>
            </div>
          </div>
          </>}
          <SmartDNSNoAlias value={form.smartdns_no_alias ?? ""} disabled={disabled} onChange={(v) => set("smartdns_no_alias", v)} />
        </>}
        <Button className="dns-form-actions" disabled={disabled || !dirty} onClick={() => void onSave(form)}><Save size={15} /> Simpan SmartDNS</Button>
      </CardBody>
    </Card>
  );
}
