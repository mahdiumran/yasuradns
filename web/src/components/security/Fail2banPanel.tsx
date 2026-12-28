import { useEffect, useState, type FormEvent } from "react";
import { Plus, ShieldCheck, Trash2, Unlock } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { Pagination, usePagination } from "../ui/pagination";
import { Spinner } from "../ui/spinner";
import { Switch } from "../ui/switch";
import {
  useAddWhitelist,
  useDeleteFail2banWhitelist,
  useFail2banBanned,
  useFail2banSettings,
  useFail2banUnban,
  useFail2banWhitelist,
  useSaveFail2banSettings,
} from "../../lib/queries";

const run = async (fn: () => Promise<unknown>, ok: string) => {
  try {
    await fn();
    toast.success(ok);
  } catch (error) {
    toast.error(error instanceof Error ? error.message : "Tindakan gagal");
  }
};

function BannedList() {
  const banned = useFail2banBanned();
  const unban = useFail2banUnban();
  const paged = usePagination(banned.data?.banned ?? []);
  if (banned.isPending) return <div role="status"><Spinner label="Memuat status fail2ban..." /></div>;
  if (banned.isError) return <div className="alert alert-critical" role="alert"><div className="alert-content-row"><span>Status fail2ban tidak dapat dimuat.</span><Button size="sm" onClick={() => void banned.refetch()}>Coba lagi</Button></div></div>;
  const st = banned.data;
  if (!st.available) return <div className="alert alert-info" role="status">fail2ban tidak terpasang{st.reason && st.reason !== "fail2ban tidak terpasang" ? ` (${st.reason})` : ""}. Pasang paket fail2ban untuk mengelola jail SSH.</div>;
  if (!st.active) return <div className="alert alert-warning" role="status">Jail sshd tidak aktif. Aktifkan lewat pengaturan jail SSH.</div>;
  if (st.banned.length === 0) return <div className="empty-state compact"><ShieldCheck size={22} aria-hidden="true" /><p>Tidak ada IP yang diblokir.</p></div>;
  return (
    <><div className="users-table-scroll"><table className="users-table"><thead><tr><th scope="col">IP</th><th scope="col">Status</th><th scope="col"><span className="sr-only">Tindakan</span></th></tr></thead><tbody>
      {paged.rows.map((ip) => <tr key={ip}>
        <td data-label="IP"><code>{ip}</code></td>
        <td data-label="Status"><Badge tone="critical">Diblokir</Badge></td>
        <td data-label="Tindakan"><div className="users-actions"><Button size="sm" aria-label={`Unban ${ip}`} onClick={() => void run(() => unban.mutateAsync(ip), `${ip} di-unban`)}><Unlock size={15} aria-hidden="true" /> Unban</Button></div></td>
      </tr>)}
    </tbody></table></div>
    <Pagination label="IP diblokir" {...paged} /></>
  );
}

function WhitelistSection() {
  const list = useFail2banWhitelist();
  const add = useAddWhitelist();
  const del = useDeleteFail2banWhitelist();
  const [cidr, setCidr] = useState("");
  const [note, setNote] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => { await add.mutateAsync({ cidr: cidr.trim(), note: note.trim() }); setCidr(""); setNote(""); }, "Whitelist ditambahkan");
  };
  const rows = list.data ?? [];
  return (
    <div className="form-stack">
      <form onSubmit={submit} className="sec-inline-form" aria-label="Tambah whitelist fail2ban">
        <div className="form-field"><Label htmlFor="f2b-wl-cidr">IP atau CIDR</Label><Input id="f2b-wl-cidr" mono value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="203.0.113.0/24" required /></div>
        <div className="form-field"><Label htmlFor="f2b-wl-note">Catatan</Label><Input id="f2b-wl-note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} placeholder="mis. kantor NOC" /></div>
        <Button type="submit" variant="primary" disabled={add.isPending || cidr.trim() === ""}><Plus size={15} aria-hidden="true" /> Tambah whitelist</Button>
      </form>
      {list.isPending ? <div role="status"><Spinner label="Memuat whitelist..." /></div> : null}
      {list.isError ? <div className="alert alert-critical" role="alert">Whitelist tidak dapat dimuat.</div> : null}
      {list.isSuccess && rows.length === 0 ? <div className="empty-state compact"><p>Whitelist kosong.</p></div> : null}
      {rows.length > 0 ? <div className="users-table-scroll"><table className="users-table"><thead><tr><th scope="col">IP / CIDR</th><th scope="col">Catatan</th><th scope="col"><span className="sr-only">Tindakan</span></th></tr></thead><tbody>
        {rows.map((r) => <tr key={r.id}>
          <td data-label="IP / CIDR"><code>{r.cidr}</code></td>
          <td data-label="Catatan">{r.note || "-"}</td>
          <td data-label="Tindakan"><div className="users-actions"><Button size="sm" variant="ghost" aria-label={`Hapus whitelist ${r.cidr}`} title="Hapus" onClick={() => void run(() => del.mutateAsync(r.id), `${r.cidr} dihapus dari whitelist`)}><Trash2 size={15} aria-hidden="true" /></Button></div></td>
        </tr>)}
      </tbody></table></div> : null}
    </div>
  );
}

function SettingsForm() {
  const q = useFail2banSettings();
  const save = useSaveFail2banSettings();
  const [enabled, setEnabled] = useState(false);
  const [bantime, setBantime] = useState("");
  const [findtime, setFindtime] = useState("");
  const [maxretry, setMaxretry] = useState("5");
  useEffect(() => {
    if (!q.data) return;
    setEnabled(q.data.settings.enabled);
    setBantime(q.data.settings.bantime);
    setFindtime(q.data.settings.findtime);
    setMaxretry(String(q.data.settings.maxretry));
  }, [q.data]);
  if (q.isPending) return <div role="status"><Spinner label="Memuat pengaturan..." /></div>;
  if (q.isError) return <div className="alert alert-critical" role="alert">Pengaturan tidak dapat dimuat.</div>;
  const unavailable = !q.data.available;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(() => save.mutateAsync({ enabled, bantime: bantime.trim(), findtime: findtime.trim(), maxretry: Number(maxretry) }), "Pengaturan fail2ban diterapkan");
  };
  return (
    <form onSubmit={submit} className="form-stack" aria-label="Pengaturan jail SSH">
      {unavailable ? <div className="alert alert-info" role="status">fail2ban tidak terpasang; pengaturan tidak dapat diterapkan.</div> : null}
      <div className="sec-switch-row">
        <div>
          <strong>Jail SSH aktif</strong>
          <span className="hint">Blokir IP yang berulang kali gagal login SSH.</span>
        </div>
        <Switch checked={enabled} onChange={setEnabled} label="Jail SSH aktif" disabled={unavailable} />
      </div>
      <div className="sec-field-grid">
        <div className="form-field"><Label htmlFor="f2b-bantime">Bantime</Label><Input id="f2b-bantime" mono value={bantime} onChange={(e) => setBantime(e.target.value)} disabled={unavailable} placeholder="1h" required /><span className="hint">Lama blokir; -1 = permanen.</span></div>
        <div className="form-field"><Label htmlFor="f2b-findtime">Findtime</Label><Input id="f2b-findtime" mono value={findtime} onChange={(e) => setFindtime(e.target.value)} disabled={unavailable} placeholder="10m" required /><span className="hint">Jendela hitung gagal.</span></div>
        <div className="form-field"><Label htmlFor="f2b-maxretry">Maxretry</Label><Input id="f2b-maxretry" mono type="number" min={1} max={100} value={maxretry} onChange={(e) => setMaxretry(e.target.value)} disabled={unavailable} required /><span className="hint">Gagal sebelum diblokir.</span></div>
      </div>
      <span className="hint">Format waktu: detik atau 10m, 1h, 1d, 1w.</span>
      <div className="sec-form-footer">
        {q.data.active ? <span className="hint">Aktif: <Badge tone="neutral">bantime {q.data.live.bantime}s</Badge> <Badge tone="neutral">findtime {q.data.live.findtime}s</Badge> <Badge tone="neutral">maxretry {q.data.live.maxretry}</Badge></span> : <span />}
        <Button type="submit" variant="primary" disabled={unavailable || save.isPending}>Simpan dan terapkan</Button>
      </div>
    </form>
  );
}

export function Fail2banPanel() {
  return (
    <section className="sec-section" aria-labelledby="f2b-title">
      <div className="sec-section-head">
        <h2 id="f2b-title">Fail2ban → SSH</h2>
        <p>Blokir otomatis IP yang menyerang SSH, dan kecualikan jaringan tepercaya.</p>
      </div>
      <Card>
        <CardHeader title="IP diblokir" description="IP yang sedang diblokir jail sshd." />
        <CardBody><BannedList /></CardBody>
      </Card>
      <Card>
        <CardHeader title="Pengaturan jail SSH" description="Disimpan hanya bila fail2ban berhasil memuat ulang." />
        <CardBody><SettingsForm /></CardBody>
      </Card>
      <Card>
        <CardHeader title="Whitelist" description="IP atau CIDR yang diabaikan fail2ban (ignoreip). Loopback selalu disertakan." />
        <CardBody><WhitelistSection /></CardBody>
      </Card>
    </section>
  );
}
