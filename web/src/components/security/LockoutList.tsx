import { ShieldCheck, Unlock } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Pagination, usePagination } from "../ui/pagination";
import { Spinner } from "../ui/spinner";
import { useAddWhitelist, useLockouts, useUnlockIP } from "../../lib/queries";

function formatRemaining(sec: number) {
  if (sec <= 0) return "-";
  return `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}d`;
}

export function LockoutList() {
  const lockouts = useLockouts();
  const unlock = useUnlockIP();
  const whitelist = useAddWhitelist();
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    try { await fn(); toast.success(ok); } catch (error) { toast.error(error instanceof Error ? error.message : "Tindakan gagal"); }
  };
  const list = lockouts.data ?? [];
  const paged = usePagination(list);
  return (
    <section className="sec-section" aria-labelledby="lockout-title">
      <div className="sec-section-head">
        <h2 id="lockout-title">Lockout login</h2>
        <p>IP yang diblokir sementara setelah 5 kali gagal login dalam 15 menit.</p>
      </div>
      <Card>
        <CardHeader title="IP terkunci" description="Buka kunci untuk mengizinkan login lagi, atau whitelist IP tepercaya di fail2ban." />
        <CardBody>
          {lockouts.isPending ? <div role="status"><Spinner label="Memuat daftar lockout..." /></div> : null}
          {lockouts.isError ? <div className="alert alert-critical" role="alert"><div className="alert-content-row"><span>Daftar lockout tidak dapat dimuat.</span><Button size="sm" onClick={() => void lockouts.refetch()}>Coba lagi</Button></div></div> : null}
          {lockouts.isSuccess && list.length === 0 ? <div className="empty-state compact"><ShieldCheck size={22} aria-hidden="true" /><p>Tidak ada IP yang terkunci.</p></div> : null}
          {lockouts.isSuccess && list.length > 0 ? <><div className="users-table-scroll"><table className="users-table"><thead><tr><th scope="col">IP</th><th scope="col">Status</th><th scope="col">Gagal</th><th scope="col">Percobaan terakhir</th><th scope="col">Sisa waktu</th><th scope="col"><span className="sr-only">Tindakan</span></th></tr></thead><tbody>{paged.rows.map((r) => <tr key={r.ip}>
            <td data-label="IP"><code>{r.ip}</code></td>
            <td data-label="Status"><Badge tone={r.locked ? "critical" : "neutral"}>{r.locked ? "Terkunci" : "Kedaluwarsa"}</Badge></td>
            <td data-label="Gagal">{r.failures}</td>
            <td data-label="Percobaan terakhir">{new Date(r.last_attempt).toLocaleString("id-ID")}</td>
            <td data-label="Sisa waktu">{formatRemaining(r.remaining_seconds)}</td>
            <td data-label="Tindakan"><div className="users-actions">
              <Button size="sm" aria-label={`Buka kunci ${r.ip}`} title="Buka kunci" onClick={() => void run(() => unlock.mutateAsync(r.ip), `Kunci ${r.ip} dibuka`)}><Unlock size={15} aria-hidden="true" /> Buka</Button>
              <Button size="sm" variant="ghost" aria-label={`Whitelist ${r.ip}`} title="Tambah ke whitelist fail2ban" onClick={() => void run(() => whitelist.mutateAsync({ cidr: r.ip, note: "dari daftar lockout" }), `${r.ip} ditambahkan ke whitelist`)}><ShieldCheck size={15} aria-hidden="true" /> Whitelist</Button>
            </div></td>
          </tr>)}</tbody></table></div><Pagination label="IP terkunci" {...paged} /></> : null}
        </CardBody>
      </Card>
    </section>
  );
}
