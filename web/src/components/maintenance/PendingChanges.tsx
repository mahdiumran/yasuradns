import { CheckCircle2, FileDiff, History, Zap } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { useConfigDiff, useConfigStatus } from "../../lib/queries";
import { useAuth } from "../../lib/auth";
import { useConfigActions } from "../config/ConfigActions";
import { activationLabel } from "../config/ApplyDialog";
import { DiffView } from "../config/DiffView";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";

// Saving on config pages only writes the draft; this card is the single place to review and apply it.
export function PendingChanges() {
  const { user } = useAuth();
  const actions = useConfigActions();
  const status = useConfigStatus();
  const pending = Boolean(status.data?.pending);
  const diff = useConfigDiff(pending);
  const changed = (diff.data?.files ?? []).filter((f) => f.status !== "unchanged");
  const kind = status.data?.activation.kind ?? "none";
  const canApply = user?.role !== "viewer";

  return (
    <Card>
      <CardHeader
        title="Terapkan perubahan konfigurasi"
        description="Draft yang disimpan dari halaman konfigurasi belum aktif sampai diterapkan di sini. Penerapan memvalidasi, membuat snapshot, lalu rollback otomatis jika gagal."
        action={
          <div className="inline-actions">
            <Link to="/config/history" className="btn">
              <History size={15} aria-hidden="true" /> Riwayat konfigurasi
            </Link>
            {pending ? (
              <Button variant="primary" onClick={actions.openApply} disabled={!canApply}>
                <Zap size={15} aria-hidden="true" /> Terapkan perubahan
              </Button>
            ) : null}
          </div>
        }
      />
      <CardBody>
        {status.isLoading ? (
          <div className="empty-state compact">Memuat status draft...</div>
        ) : !pending ? (
          <div className="maint-pending-empty">
            <CheckCircle2 size={18} aria-hidden="true" /> Tidak ada perubahan tertunda. Konfigurasi aktif sama dengan draft (revisi {status.data?.applied_revision ?? "-"}).
          </div>
        ) : (
          <div className="maint-pending">
            <div className="maint-pending-meta">
              <Badge tone={kind === "restart" ? "warning" : "info"}>{activationLabel(kind)}</Badge>
              <span><FileDiff size={14} aria-hidden="true" /> {changed.length} file berubah</span>
              <span>Draft revisi {status.data?.draft_revision} · aktif revisi {status.data?.applied_revision}</span>
              {!canApply ? <span>Peran viewer hanya dapat melihat.</span> : null}
            </div>
            {kind === "restart" && status.data?.activation.reasons?.length ? (
              <div className="alert alert-warning">Butuh restart Unbound karena: {status.data.activation.reasons.join(", ")}.</div>
            ) : null}
            {diff.isLoading ? (
              <div className="empty-state compact">Memuat diff...</div>
            ) : diff.isError ? (
              <div className="alert alert-critical">{(diff.error as Error).message}</div>
            ) : (
              <div className="maint-diff-scroll"><DiffView files={diff.data?.files ?? []} /></div>
            )}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
