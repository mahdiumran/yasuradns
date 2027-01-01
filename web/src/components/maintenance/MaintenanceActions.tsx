import { useState } from "react";
import { DatabaseZap, Download, Eraser, Power, RefreshCw, RotateCcw, RotateCw, type LucideIcon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody } from "../ui/card";
import { Dialog } from "../ui/dialog";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { JobLogDialog } from "../jobs/JobLogDialog";
import { useMaintenanceAction } from "../../lib/queries";
import { useAuth } from "../../lib/auth";

interface ActionDef {
  key: string;
  title: string;
  path: string;
  summary: string;
  consequence: string;
  superuserOnly: boolean;
  phrase?: string;
  kind: "sync" | "job" | "reboot";
  danger?: boolean;
  icon: LucideIcon;
  group: string;
}

export const actions: ActionDef[] = [
  { key: "reload", icon: RefreshCw, group: "Unbound", title: "Reload Unbound", path: "/api/actions/reload", kind: "sync", superuserOnly: false,
    summary: "Muat ulang konfigurasi Unbound tanpa memutus layanan.",
    consequence: "Unbound memuat ulang konfigurasi aktif. Cache dapat dikosongkan sebagian. Restart tidak dilakukan." },
  { key: "restart", icon: RotateCw, group: "Unbound", title: "Restart Unbound", path: "/api/actions/restart", kind: "sync", superuserOnly: false,
    summary: "Restart layanan Unbound dan tunggu hingga sehat.",
    consequence: "Layanan DNS terhenti sesaat dan cache hilang. Jika Unbound tidak sehat setelah restart, bukti crash ditampilkan." },
  { key: "blocklist", icon: Download, group: "Blocklist", title: "Update Blacklist", path: "/api/maintenance/update-blocklist", kind: "job", superuserOnly: false,
    summary: "Unduh sumber blocklist, validasi, lalu ganti database dengan fallback otomatis.",
    consequence: "Database blocklist diganti hanya jika validasi lolos; jika gagal, versi sebelumnya dipertahankan. Log tampil langsung." },
  { key: "clear", icon: Eraser, group: "Data", title: "Hapus Log & Statistik", path: "/api/maintenance/clear-data", kind: "sync", superuserOnly: true, phrase: "HAPUS", danger: true,
    summary: "Kosongkan log query DNS, log job, angka statistik, dan riwayat grafik.",
    consequence: "Log query DNS, log job yang sudah selesai, angka statistik, dan riwayat grafik dihapus permanen; ekspor CSV dulu bila perlu. DIPERTAHANKAN: Audit, daftar kejadian, dan seluruh konfigurasi. DNS tetap berjalan." },
  { key: "reset", icon: RotateCcw, group: "Konfigurasi", title: "Reset ke Default", path: "/api/maintenance/reset", kind: "job", superuserOnly: true, phrase: "RESET", danger: true,
    summary: "Kembalikan konfigurasi DNS/panel ke bawaan instalasi baru.",
    consequence: "Daftar whitelist/blacklist, sumber blocklist, forwarder, resolver, hosts, opsi, dan Lamanlabuh kembali ke default. DIPERTAHANKAN: pengguna, kata sandi admin, 2FA, sesi, port web/SSH, pengaturan dan whitelist fail2ban, daftar Clients, serta konfigurasi jaringan. Snapshot dibuat lebih dulu dan dapat diterapkan kembali dari Riwayat Konfigurasi." },
  { key: "reboot", icon: Power, group: "Server", title: "Reboot Server", path: "/api/maintenance/reboot", kind: "reboot", superuserOnly: true, phrase: "REBOOT", danger: true,
    summary: "Reboot seluruh server (aksi terpisah dari reload/restart).",
    consequence: "Server akan reboot dan koneksi panel akan terputus. Layanan DNS berhenti selama boot. Tindakan dicatat di audit sebelum reboot." },
  { key: "smartdns-restart", icon: RotateCw, group: "SmartDNS", title: "Restart SmartDNS", path: "/api/maintenance/smartdns/restart", kind: "sync", superuserOnly: false,
    summary: "Restart layanan SmartDNS tanpa mengubah konfigurasinya.",
    consequence: "SmartDNS berhenti sesaat; selama itu Unbound mencari jawaban sendiri. Hanya bisa dijalankan saat SmartDNS aktif." },
  { key: "smartdns-cache", icon: DatabaseZap, group: "SmartDNS", title: "Hapus Cache SmartDNS", path: "/api/maintenance/smartdns/clear-cache", kind: "sync", superuserOnly: false,
    summary: "Buang jawaban dan hasil ukur yang tersimpan agar IP tercepat diukur ulang.",
    consequence: "Cache SmartDNS di memori dan disk dikosongkan, lalu layanannya dijalankan ulang. Jawaban yang masih ada di cache Unbound tetap dipakai sampai TTL-nya habis. Hanya bisa dijalankan saat SmartDNS aktif." },
  { key: "smartdns-log", icon: Eraser, group: "SmartDNS", title: "Hapus Log SmartDNS", path: "/api/maintenance/smartdns/clear-log", kind: "sync", superuserOnly: false,
    summary: "Kosongkan log layanan SmartDNS di server.",
    consequence: "Log SmartDNS dihapus permanen. Log sistem, log query DNS, dan riwayat Upstream SmartDNS tidak ikut terhapus." },
];

export function MaintenanceActions() {
  const { user } = useAuth();
  const run = useMaintenanceAction();
  const [pending, setPending] = useState<ActionDef | null>(null);
  const [typed, setTyped] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [disconnected, setDisconnected] = useState("");
  const role = user?.role ?? "viewer";

  const allowed = (a: ActionDef) => (a.superuserOnly ? role === "superuser" : role !== "viewer");
  const close = () => {
    setPending(null);
    setTyped("");
  };
  const submit = async () => {
    if (!pending) return;
    const a = pending;
    try {
      const res = await run.mutateAsync({ path: a.path, body: a.phrase ? { confirm: typed } : undefined });
      close();
      if (a.kind === "job" && res.job_id) setJobId(res.job_id);
      else if (a.kind === "reboot") setDisconnected(res.message ?? "Server akan reboot; koneksi panel akan terputus.");
      else toast.success(`${a.title} berhasil`);
    } catch (error) {
      close();
      toast.error(error instanceof Error ? error.message : `${a.title} gagal`);
    }
  };

  return (
    <>
      {disconnected ? <div role="alert" className="alert alert-warning">{disconnected} Panel tidak akan merespons sampai server menyala kembali.</div> : null}
      {role === "viewer" ? <p role="status" className="alert alert-info">Peran viewer hanya dapat melihat; aksi dinonaktifkan.</p> : null}
      {[false, true].map((smartdns) => <section key={String(smartdns)} className="maint-section" aria-label={smartdns ? "Pemeliharaan SmartDNS" : "Pemeliharaan DNS dan server"}>
        <h2>{smartdns ? "SmartDNS" : "DNS dan server"}</h2>
        <div className="maint-grid">
        {actions.filter((a) => (a.group === "SmartDNS") === smartdns).map((a) => {
          const Icon = a.icon;
          return (
            <Card key={a.key} className={a.danger ? "maint-card maint-card-danger" : "maint-card"}>
              <CardBody>
                <div className="maint-card-head">
                  <span className="maint-card-icon" aria-hidden="true"><Icon size={18} /></span>
                  <span className="eyebrow">{a.group}</span>
                  <Badge tone={a.danger ? "critical" : a.superuserOnly ? "warning" : "neutral"}>{a.danger ? "Berisiko" : a.superuserOnly ? "Superuser" : "Rutin"}</Badge>
                </div>
                <p className="maint-card-summary">{a.summary}</p>
                {!allowed(a) ? <p className="maint-card-note">{a.superuserOnly ? "Hanya superuser." : "Tidak diizinkan untuk peran Anda."}</p> : null}
                <Button type="button" variant={a.danger ? "danger" : "primary"} disabled={!allowed(a) || run.isPending} onClick={() => { setTyped(""); setPending(a); }}>
                  <Icon size={15} aria-hidden="true" /> {a.title}
                </Button>
              </CardBody>
            </Card>
          );
        })}
        </div>
      </section>)}
      <Dialog
        open={pending !== null}
        onClose={close}
        title={pending ? `Konfirmasi: ${pending.title}` : ""}
        footer={
          <>
            <Button type="button" variant="ghost" onClick={close}>Batal</Button>
            <Button type="button" variant={pending?.danger ? "danger" : "primary"} disabled={run.isPending || (pending?.phrase !== undefined && typed !== pending.phrase)} onClick={() => void submit()}>Jalankan</Button>
          </>
        }
      >
        {pending ? (
          <>
            <p>{pending.consequence}</p>
            {pending.phrase ? (
              <div>
                <Label htmlFor="maint-confirm">Ketik {pending.phrase} untuk konfirmasi</Label>
                <Input id="maint-confirm" mono value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
              </div>
            ) : null}
          </>
        ) : null}
      </Dialog>
      <JobLogDialog jobId={jobId} onClose={() => setJobId(null)} />
    </>
  );
}
