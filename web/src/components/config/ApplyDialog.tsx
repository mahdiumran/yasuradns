import { useEffect, useState } from "react";
import { Info, RefreshCw, TriangleAlert } from "lucide-react";
import { ApiError } from "../../lib/api";
import { useConfigDiff, useConfigStatus } from "../../lib/queries";
import { useConfigActions } from "./ConfigActions";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { DiffView } from "./DiffView";

export function activationLabel(kind: string): string {
  if (kind === "restart") return "butuh restart";
  if (kind === "reload") return "butuh reload";
  return "tanpa aktivasi";
}

export function ApplyDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const actions = useConfigActions();
  const diffQuery = useConfigDiff(open);
  const statusQuery = useConfigStatus(open);
  const [confirmed, setConfirmed] = useState(false);
  const [requiresRestart, setRequiresRestart] = useState(false);
  const [reasons, setReasons] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const activation = diffQuery.data?.activation;
  const restart = activation?.kind === "restart" || requiresRestart;
  const files = (diffQuery.data?.files ?? []).filter((f) => f.status !== "unchanged");
  const pending = files.length > 0;

  useEffect(() => {
    if (!open) return;
    setConfirmed(false);
    setRequiresRestart(false);
    setReasons([]);
    setError("");
    setBusy(false);
  }, [open]);

  useEffect(() => {
    if (!open || !activation) return;
    if (activation.kind === "restart") {
      setRequiresRestart(true);
      setReasons(activation.reasons ?? []);
    }
  }, [open, activation]);

  const handleApply = async () => {
    setError("");
    setBusy(true);
    try {
      await actions.startApply(restart ? confirmed : false);
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError) {
        if (err.code === "restart_confirmation_required") {
          setRequiresRestart(true);
          setConfirmed(false);
          const r = (err.extra.reasons as string[] | undefined) ?? [];
          setReasons(r);
          setError("Perubahan memerlukan restart Unbound. Konfirmasi terlebih dahulu lalu terapkan kembali.");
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
      title="Terapkan perubahan"
      description="Tinjau dampak perubahan draft sebelum diterapkan ke sistem."
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Batal
          </Button>
          <Button
            variant="primary"
            onClick={() => void handleApply()}
            disabled={!pending || busy || (restart && !confirmed)}
            loading={busy}
          >
            Terapkan
          </Button>
        </>
      }
    >
      <div className="apply-summary">
        <div className="apply-summary-row">
          <span className="apply-summary-key">Aktivasi</span>
          <div className="apply-summary-val">
            {activation?.kind === "restart" ? (
              <Badge tone="warning">Restart Unbound</Badge>
            ) : activation?.kind === "reload" ? (
              <Badge tone="info">Reload Unbound</Badge>
            ) : (
              <Badge tone="neutral">Tidak ada perubahan</Badge>
            )}
            <span className="hint">Draft revisi {statusQuery.data?.draft_revision ?? "—"} · diterapkan revisi {statusQuery.data?.applied_revision ?? "—"}</span>
          </div>
        </div>
        <div className="apply-summary-row">
          <span className="apply-summary-key">File terdampak</span>
          <div className="apply-summary-val">
            {diffQuery.isLoading ? (
              <span className="hint">Memuat...</span>
            ) : files.length === 0 ? (
              <span className="hint">Tidak ada file yang berubah.</span>
            ) : (
              <ul className="affected-list">
                {files.map((f) => (
                  <li key={f.path}>
                    <code>{f.path}</code>
                    <span className="hint">
                      +{f.added} / −{f.removed}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      {restart ? (
        <div className="alert alert-warning apply-restart">
          <TriangleAlert size={18} aria-hidden="true" />
          <div>
            <strong>Restart diperlukan untuk menerapkan perubahan ini.</strong>
            <p>
              Layanan DNS akan terputus sekitar 2–5 detik saat Unbound dimulai ulang. Konfigurasi yang gagal
              diverifikasi akan dikembalikan secara otomatis.
            </p>
            {reasons.length > 0 && <p className="hint">Opsi terdampak: {reasons.join(", ")}</p>}
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />
              <span>Saya siap DNS terputus 2–5 detik</span>
            </label>
          </div>
        </div>
      ) : activation?.kind === "reload" ? (
        <div className="alert alert-info">
          <Info size={18} aria-hidden="true" />
          <div>
            <strong>Reload diperlukan.</strong>
            <p>Unbound akan dimuat ulang tanpa memutus layanan DNS. Perubahan pada Lamanlabuh dan file konfigurasi diterapkan dengan aman.</p>
          </div>
        </div>
      ) : null}

      {error && <div className="alert alert-critical">{error}</div>}

      <details className="apply-diff-details" open>
        <summary>
          <RefreshCw size={14} aria-hidden="true" /> Pratinjau perubahan
        </summary>
        <div className="apply-diff-body">
          {diffQuery.isLoading ? (
            <span className="hint">Memuat diff...</span>
          ) : (
            <DiffView files={diffQuery.data?.files ?? []} />
          )}
        </div>
      </details>
    </Dialog>
  );
}
