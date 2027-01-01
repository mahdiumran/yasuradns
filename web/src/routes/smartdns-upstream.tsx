import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { api } from "../lib/api";
import { fmtPct } from "../lib/monitor";
import { Badge } from "../components/ui/badge";
import { Card, CardBody } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";

interface Slot { ok: number; total: number; }
interface Upstream { server: string; status: "ok" | "error" | "unsupported" | "pending"; latency_ms: number; error?: string; checked_at: string | null; ok: number; total: number; avg_latency_ms: number; slots: Slot[]; }
interface Response { upstreams: Upstream[]; slots_from: string; slot_seconds: number; }

const STATUS = {
  ok: ["success", "Tersedia"],
  error: ["critical", "Gagal"],
  unsupported: ["neutral", "Tidak bisa dicek"],
  pending: ["neutral", "Menunggu cek pertama"],
} as const;
const time = (ms: number) => new Date(ms).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
const slotClass = (s: Slot) => s.total === 0 ? "" : s.ok === s.total ? "up" : s.ok === 0 ? "down" : "partial";

export function UpstreamTable({ data }: { data: Response }) {
  const from = Date.parse(data.slots_from);
  return (
    <Table aria-label="Ketersediaan upstream SmartDNS">
      <thead><tr><th>Server</th><th>Status</th><th>Latensi</th><th>Rata-rata 24 jam</th><th>Ketersediaan</th><th>24 jam terakhir</th></tr></thead>
      <tbody>{data.upstreams.map((u) => <tr key={u.server}>
        <td className="mono">{u.server}</td>
        <td><Badge tone={STATUS[u.status][0]}>{STATUS[u.status][1]}</Badge>{u.error && <div className="hint">{u.error}</div>}{u.checked_at && <div className="hint">Dicek {time(Date.parse(u.checked_at))}</div>}</td>
        <td>{u.status === "ok" ? `${u.latency_ms} ms` : "—"}</td>
        <td>{u.ok > 0 ? `${u.avg_latency_ms} ms` : "—"}</td>
        <td>{u.total > 0 ? fmtPct(u.ok / u.total) : "—"}</td>
        <td><div className="uptime-bar" role="img" aria-label={`${u.ok} dari ${u.total} pengecekan berhasil`}>{u.slots.map((s, i) => <span key={i} className={slotClass(s)} title={`${time(from + i * data.slot_seconds * 1000)}: ${s.total ? `${s.ok}/${s.total} berhasil` : "tidak ada data"}`} />)}</div></td>
      </tr>)}</tbody>
    </Table>
  );
}

export function SmartDNSUpstreamPage() {
  const q = useQuery({ queryKey: ["smartdns-upstreams"], queryFn: () => api<Response>("/api/smartdns/upstreams"), refetchInterval: 15_000 });
  return (
    <div className="page-stack">
      <div className="page-header">
        <div><p className="eyebrow">Monitor</p><h1>Upstream SmartDNS</h1><p className="page-description">Server DNS yang sedang dipakai SmartDNS, dicek setiap menit. Satu batang mewakili 30 menit.</p></div>
      </div>
      {q.isError && <div className="alert alert-critical" role="alert">Gagal memuat status upstream: {(q.error as Error).message}</div>}
      {q.isLoading && <Spinner label="Memuat status upstream..." />}
      {q.data && <Card><CardBody>
        {q.data.upstreams.length === 0
          ? <div className="empty-state">SmartDNS belum aktif. Nyalakan di menu <Link to="/smartdns">SmartDNS</Link>, lalu terapkan.</div>
          : <UpstreamTable data={q.data} />}
      </CardBody></Card>}
    </div>
  );
}
