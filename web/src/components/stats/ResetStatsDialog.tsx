import { useState } from "react";
import { toast } from "sonner";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { Switch } from "../ui/switch";
import { useResetStats } from "../../lib/monitor";

export const RESET_PHRASE = "RESET STATISTIK";

export function ResetStatsDialog({ open, onClose, canClearHistory }: { open: boolean; onClose: () => void; canClearHistory: boolean }) {
  const [typed, setTyped] = useState("");
  const [history, setHistory] = useState(false);
  const reset = useResetStats();
  const close = () => {
    setTyped("");
    setHistory(false);
    onClose();
  };
  const submit = async () => {
    try {
      await reset.mutateAsync({ confirm: typed, history });
      toast.success(history ? "Statistik dan riwayat grafik di-reset" : "Counter statistik Unbound di-reset");
      close();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Reset statistik gagal");
    }
  };
  return (
    <Dialog
      open={open}
      onClose={close}
      title="Reset statistik Unbound"
      description={`Counter live Unbound dimulai lagi dari nol. ${history ? "Semua riwayat grafik ikut dihapus dan tidak dapat dikembalikan." : "Riwayat grafik yang sudah tersimpan tidak dihapus."}`}
      footer={
        <>
          <Button type="button" onClick={close}>Batal</Button>
          <Button type="button" variant="danger" disabled={typed !== RESET_PHRASE} loading={reset.isPending} onClick={() => void submit()}>
            Reset statistik
          </Button>
        </>
      }
    >
      {canClearHistory && (
        <div className="reset-history-row">
          <Switch checked={history} onChange={setHistory} label="Hapus juga riwayat grafik" disabled={reset.isPending} />
          <span aria-hidden="true">Hapus juga riwayat grafik</span>
        </div>
      )}
      <Label htmlFor="reset-stats-confirm">{`Ketik ${RESET_PHRASE} untuk konfirmasi`}</Label>
      <Input id="reset-stats-confirm" value={typed} autoComplete="off" onChange={(e) => setTyped(e.target.value)} />
    </Dialog>
  );
}
