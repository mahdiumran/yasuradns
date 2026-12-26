import { useState } from "react";
import { AlertCircle, GitCompareArrows, RotateCcw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "../../lib/api";
import { invalidateConfig, useConfigStatus } from "../../lib/queries";
import { useQueryClient } from "@tanstack/react-query";
import { useConfigActions } from "../config/ConfigActions";
import { activationLabel } from "../config/ApplyDialog";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";

export function PendingTray() {
  const { data: status } = useConfigStatus();
  const actions = useConfigActions();
  const qc = useQueryClient();
  const [discardOpen, setDiscardOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (!status?.pending) return null;

  const discard = async () => {
    setBusy(true);
    setError("");
    try {
      await api("/api/config/discard", { method: "POST" });
      await invalidateConfig(qc);
      setDiscardOpen(false);
      toast.success("Perubahan draft dibuang");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal membuang perubahan");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="pending-tray" role="status" aria-live="polite">
        <span className="pending-tray-icon" aria-hidden="true">
          <AlertCircle size={18} />
        </span>
        <div className="pending-tray-text">
          <strong>
            <span data-testid="pending-count">{status.pending_count}</span> perubahan tertunda
          </strong>
          <span className="pending-tray-sub">
            {activationLabel(status.activation.kind)} · {status.changed_files} file konfigurasi
          </span>
        </div>
        <div className="pending-tray-actions">
          {!actions.modalOpen && (
            <>
              <Button size="sm" onClick={actions.openDiff}>
                <GitCompareArrows size={15} aria-hidden="true" /> Lihat diff
              </Button>
              <Button
                size="sm"
                variant="primary"
                onClick={actions.openApply}
                disabled={status.activation.kind === "none"}
              >
                Terapkan
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setDiscardOpen(true)}>
                <Trash2 size={15} aria-hidden="true" /> Buang
              </Button>
            </>
          )}
        </div>
      </div>
      <Dialog
        open={discardOpen}
        onClose={() => setDiscardOpen(false)}
        title="Buang perubahan draft?"
        description="Draft akan dikembalikan ke konfigurasi yang terakhir diterapkan. Tindakan ini tidak mengubah konfigurasi aktif."
        footer={
          <>
            <Button variant="ghost" onClick={() => setDiscardOpen(false)} disabled={busy}>
              Batal
            </Button>
            <Button variant="danger" onClick={() => void discard()} loading={busy}>
              <RotateCcw size={15} aria-hidden="true" /> Buang perubahan
            </Button>
          </>
        }
      >
        {error && <div className="alert alert-critical">{error}</div>}
        <p>
          {status.pending_count} file berubah pada draft revisi {status.draft_revision}. Revisi yang diterapkan
          tetap {status.applied_revision}.
        </p>
      </Dialog>
    </>
  );
}
