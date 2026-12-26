import { useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { ArrowLeft, History, RotateCcw, TriangleAlert } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useVersions } from "../lib/queries";
import { formatDateTime, type VersionRow } from "../lib/types";
import { useConfigActions } from "../components/config/ConfigActions";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Dialog } from "../components/ui/dialog";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";

export function ConfigHistoryPage() {
  const canRollback = useAuth().user?.role === "superuser";
  const { data, isLoading, isError, error } = useVersions();
  const actions = useConfigActions();
  const [selected, setSelected] = useState<VersionRow | null>(null);
  const [requiresRestart, setRequiresRestart] = useState(false);
  const [reasons, setReasons] = useState<string[]>([]);
  const [confirmed, setConfirmed] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!selected) return;
    setRequiresRestart(false);
    setReasons([]);
    setConfirmed(false);
    setSubmitError("");
    setBusy(false);
  }, [selected]);

  const reapply = async () => {
    if (!selected) return;
    setSubmitError("");
    setBusy(true);
    try {
      const res = await api<{ job_id: string }>(`/api/config/versions/${selected.id}/apply`, {
        method: "POST",
        body: JSON.stringify({ restart_confirmed: requiresRestart ? confirmed : false }),
      });
      setSelected(null);
      actions.watchJob(res.job_id);
      toast.info("Menerapkan ulang revisi...");
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError) {
        if (err.code === "restart_confirmation_required") {
          setRequiresRestart(true);
          setReasons((err.extra.reasons as string[] | undefined) ?? []);
          setConfirmed(false);
          setSubmitError("Revisi ini memerlukan restart Unbound. Konfirmasi terlebih dahulu.");
          return;
        }
        setSubmitError(err.message);
      } else {
        setSubmitError(err instanceof Error ? err.message : "Gagal menerapkan ulang revisi");
      }
    }
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Konfigurasi</p>
          <h1>Riwayat konfigurasi</h1>
          <p className="page-description">
            Daftar revisi yang berhasil diterapkan. Revisi lama dapat diterapkan ulang sebagai draft lalu
            diterapkan ke sistem.
          </p>
        </div>
        <Link to="/lamanlabuh" className="btn">
          <ArrowLeft size={16} aria-hidden="true" /> Kembali ke Lamanlabuh
        </Link>
      </div>

      {isLoading ? (
        <Spinner label="Memuat riwayat..." />
      ) : isError ? (
        <div className="alert alert-critical">Gagal memuat riwayat: {(error as Error).message}</div>
      ) : (
        <Card>
          <CardHeader title="Revisi diterapkan" description={`${data?.length ?? 0} revisi tercatat`} action={<History size={18} className="muted-icon" />} />
          <CardBody className="card-body-flush">
            {!data || data.length === 0 ? (
              <div className="empty-state">
                <p>Belum ada konfigurasi yang diterapkan.</p>
                <Link to="/lamanlabuh" className="btn btn-sm">
                  Buka Lamanlabuh
                </Link>
              </div>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <th style={{ width: 70 }}>Revisi</th>
                    <th>Catatan</th>
                    <th>Waktu</th>
                    <th>Aktor</th>
                    <th>Status</th>
                    <th style={{ width: 140 }}>Aksi</th>
                  </tr>
                </thead>
                <tbody>
                  {data.map((v) => (
                    <tr key={v.id} data-testid="version-row">
                      <td>
                        <strong>#{v.revision}</strong>
                      </td>
                      <td>{v.note || "—"}</td>
                      <td>{formatDateTime(v.applied_at ?? v.created_at)}</td>
                      <td>Pengguna #{v.actor_id}</td>
                      <td>
                        <Badge tone={v.status === "applied" ? "success" : "neutral"}>{v.status || "applied"}</Badge>
                      </td>
                      <td>
                        {canRollback ? (
                          <Button size="sm" onClick={() => setSelected(v)}>
                            <RotateCcw size={14} aria-hidden="true" /> Terapkan ulang
                          </Button>
                        ) : (
                          <span className="hint">Khusus superuser</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </CardBody>
        </Card>
      )}

      <Dialog
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? `Terapkan ulang revisi #${selected.revision}` : "Terapkan ulang"}
        description="Konfigurasi draft akan dipulihkan ke revisi ini lalu diterapkan."
        footer={
          <>
            <Button variant="ghost" onClick={() => setSelected(null)} disabled={busy}>
              Batal
            </Button>
            <Button
              variant="primary"
              onClick={() => void reapply()}
              disabled={busy || (requiresRestart && !confirmed)}
              loading={busy}
            >
              Terapkan ulang
            </Button>
          </>
        }
      >
        {selected && (
          <div className="page-stack">
            <p>
              Revisi <strong>#{selected.revision}</strong> dengan catatan "{selected.note || "—"}" akan
              dipulihkan ke draft dan diterapkan. Revisi saat ini tetap tersimpan di riwayat.
            </p>
            {requiresRestart && (
              <div className="alert alert-warning">
                <TriangleAlert size={18} aria-hidden="true" />
                <div>
                  <strong>Restart diperlukan untuk menerapkan revisi ini.</strong>
                  <p>DNS akan terputus sekitar 2–5 detik saat Unbound dimulai ulang.</p>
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
            )}
            {submitError && <div className="alert alert-critical">{submitError}</div>}
          </div>
        )}
      </Dialog>
    </div>
  );
}
