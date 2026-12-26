import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { ApiError } from "../../lib/api";
import { useConfigDiff } from "../../lib/queries";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { activationLabel } from "./ApplyDialog";
import { useConfigActions } from "./ConfigActions";
import { DiffView } from "./DiffView";

export function DiffDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const actions = useConfigActions();
  const query = useConfigDiff(open);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const changed = (query.data?.files ?? []).filter((f) => f.status !== "unchanged");
  const activation = query.data?.activation;

  const handleApply = async () => {
    if (!query.data) return;
    if (activation?.kind === "restart") {
      actions.openApply();
      return;
    }
    setError("");
    setBusy(true);
    try {
      await actions.startApply(false);
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError) {
        if (err.code === "restart_confirmation_required") {
          actions.openApply();
          return;
        }
        setError(err.message);
      } else {
        setError(err instanceof Error ? err.message : "Gagal menerapkan konfigurasi");
      }
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Lihat diff konfigurasi"
      description="Perbandingan konfigurasi yang sudah diterapkan dengan draft saat ini."
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Tutup
          </Button>
          <Button
            variant="primary"
            onClick={() => void handleApply()}
            disabled={busy || changed.length === 0}
            loading={busy}
          >
            Terapkan
          </Button>
        </>
      }
    >
      <div className="diff-toolbar">
        <div>
          <span className="hint">Aktivasi yang diperlukan</span>{" "}
          {activation?.kind === "restart" ? (
            <Badge tone="warning">butuh restart</Badge>
          ) : activation?.kind === "reload" ? (
            <Badge tone="info">butuh reload</Badge>
          ) : (
            <Badge tone="neutral">tidak ada perubahan</Badge>
          )}
        </div>
        <span className="hint">
          <RefreshCw size={13} aria-hidden="true" /> {changed.length} file berubah
        </span>
      </div>
      {activation?.kind === "restart" && activation.reasons?.length ? (
        <div className="alert alert-warning">
          Opsi yang memerlukan restart: {activation.reasons.join(", ")}. Klik Terapkan untuk membuka konfirmasi restart.
        </div>
      ) : null}
      {error && <div className="alert alert-critical">{error}</div>}
      {query.isLoading ? (
        <div className="empty-state compact">Memuat diff...</div>
      ) : query.isError ? (
        <div className="alert alert-critical">{(query.error as Error).message}</div>
      ) : (
        <DiffView files={query.data?.files ?? []} />
      )}
    </Dialog>
  );
}
