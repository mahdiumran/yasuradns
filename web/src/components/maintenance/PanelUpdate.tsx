import { useEffect, useRef, useState } from "react";
import { CheckCircle2, DownloadCloud, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { usePanelUpdate, usePanelUpdateStatus, useStartPanelUpdate } from "../../lib/queries";
import { useAuth } from "../../lib/auth";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Dialog } from "../ui/dialog";
import { Input } from "../ui/input";
import { Label } from "../ui/label";

export function PanelUpdate() {
  const superuser = useAuth().user?.role === "superuser";
  const check = usePanelUpdate(superuser);
  const status = usePanelUpdateStatus(superuser);
  const start = useStartPanelUpdate();
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");

  const state = status.data?.state;
  const running = state === "running";
  const wasRunning = useRef(false);
  useEffect(() => {
    // Success or rollback, the panel restarted: page assets and the CSRF key changed.
    if (wasRunning.current && !running) window.location.reload();
    wasRunning.current = running;
  }, [running]);

  if (!superuser) return null;
  const info = check.data;
  const latest = info?.newer ? info.latest : undefined;
  const close = () => {
    setOpen(false);
    setTyped("");
  };
  const submit = async () => {
    if (!latest) return;
    try {
      await start.mutateAsync(latest.version);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Pembaruan gagal dimulai");
      void status.refetch();
    }
    close();
  };

  return (
    <Card>
      <CardHeader
        title="Pembaruan panel"
        description={info ? `Versi terpasang: ${info.current}` : "Memeriksa rilis terbaru di GitHub."}
        action={
          <div className="inline-actions">
            <Button type="button" loading={check.isFetching} disabled={running} onClick={() => void check.refetch()}>
              <RefreshCw size={15} aria-hidden="true" /> Cek pembaruan
            </Button>
            {latest && !running ? (
              <Button type="button" variant="primary" onClick={() => setOpen(true)}>
                <DownloadCloud size={15} aria-hidden="true" /> Perbarui ke v{latest.version}
              </Button>
            ) : null}
          </div>
        }
      />
      <CardBody>
        <div className="maint-pending">
          {running ? (
            <div role="status" className="alert alert-info">
              Memasang v{status.data?.version}. Panel terputus selama pemasangan (beberapa menit bila Unbound ikut diperbarui) dan halaman ini dimuat ulang otomatis setelah selesai. DNS tetap berjalan.
            </div>
          ) : null}
          {state === "failed" ? (
            <div role="alert" className="alert alert-critical">Pembaruan terakhir ke v{status.data?.version} gagal: {status.data?.message}</div>
          ) : null}
          {check.isError ? (
            <div role="alert" className="alert alert-warning">{(check.error as Error).message}</div>
          ) : !info ? (
            <div className="empty-state compact">Memeriksa pembaruan...</div>
          ) : !info.configured ? (
            <p className="maint-card-note">Build ini tidak berasal dari rilis GitHub, jadi pembaruan dari panel nonaktif. Pasang panel dari paket rilis untuk mengaktifkannya.</p>
          ) : latest ? (
            <>
              <strong>Versi {latest.version} tersedia</strong>
              {latest.notes ? <pre className="update-notes">{latest.notes}</pre> : null}
            </>
          ) : (
            <div className="maint-pending-empty"><CheckCircle2 size={18} aria-hidden="true" /> Panel sudah memakai versi terbaru.</div>
          )}
        </div>
      </CardBody>
      <Dialog
        open={open}
        onClose={close}
        title={`Konfirmasi: perbarui ke v${latest?.version ?? ""}`}
        footer={
          <>
            <Button type="button" variant="ghost" onClick={close}>Batal</Button>
            <Button type="button" variant="primary" loading={start.isPending} disabled={typed !== "UPDATE"} onClick={() => void submit()}>Perbarui</Button>
          </>
        }
      >
        <p>Paket diperiksa tanda tangannya, panel dan database dicadangkan, lalu versi baru dipasang. Panel terputus selama pemasangan; DNS tetap berjalan. Bila Unbound ikut diperbarui, pemasangan butuh beberapa menit dan DNS terputus sekitar 2 detik di akhir, jadi lakukan di jam sepi. Jika versi baru tidak sehat, versi lama dipulihkan otomatis.</p>
        <div>
          <Label htmlFor="update-confirm">Ketik UPDATE untuk konfirmasi</Label>
          <Input id="update-confirm" mono value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
        </div>
      </Dialog>
    </Card>
  );
}
