import { useQueryClient } from "@tanstack/react-query";
import { Navigate } from "@tanstack/react-router";
import { useState } from "react";
import { toast } from "sonner";
import { ConflictReview } from "../components/import/ConflictReview";
import { CustomSnippet } from "../components/import/CustomSnippet";
import { MigrationStatus } from "../components/import/MigrationStatus";
import { ScanReport } from "../components/import/ScanReport";
import { JobLogDialog } from "../components/jobs/JobLogDialog";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { useAuth } from "../lib/auth";
import { useConfigStatus, useImportScan, useImportStatus, useStartImport } from "../lib/queries";

const steps = ["Pindai", "Konflik & peran", "Snippet kustom", "Cadangan & jalankan"];

export function ImportPage() {
  const { user } = useAuth();
  if (user?.role !== "superuser") return <Navigate to="/" replace />;
  return <ImportContent />;
}

// Separate component so the superuser-only queries never fire for other roles.
function ImportContent() {
  const scan = useImportScan();
  const status = useImportStatus(true);
  const config = useConfigStatus();
  const start = useStartImport();
  const qc = useQueryClient();
  const [step, setStep] = useState(0);
  const [ack, setAck] = useState(false);
  const [apply, setApply] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [showLog, setShowLog] = useState(false);
  const summary = scan.data?.summary;
  const detected = summary?.detected === true;

  const run = async (path: "apply" | "migrate") => {
    const revision = config.data?.draft_revision;
    const body = { expected_revision: revision, ...(path === "migrate" ? { backup_ack: ack, apply } : {}) };
    try {
      const res = await start.mutateAsync({ path, body });
      setJobId(res.job_id);
      setShowLog(true);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Gagal memulai impor");
    }
  };
  const closeLog = () => {
    setShowLog(false);
    void qc.invalidateQueries({ queryKey: ["import", "status"] });
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Impor</h1>
          <p className="page-description">Pindahkan konfigurasi panel lama ke draft, lalu tinjau sebelum diterapkan.</p>
        </div>
        <Button onClick={() => void scan.refetch()} loading={scan.isFetching}>Pindai ulang</Button>
      </div>

      {scan.isPending && <p role="status">Memindai panel lama...</p>}
      {scan.isError && <div className="alert alert-critical" role="alert">Pemindaian gagal: {scan.error.message}</div>}
      {summary && !detected && (
        <div className="empty-state" data-testid="import-empty">
          <p>Panel lama tidak ditemukan di server ini. Tidak ada yang perlu diimpor.</p>
          <Button variant="primary" disabled>Buat draft</Button>
        </div>
      )}
      {status.data?.imported && (
        <div className="alert alert-info">Impor sudah pernah dijalankan. Mengulang akan menggabungkan data ke draft tanpa duplikat.</div>
      )}

      {summary && detected && (
        <>
          <nav aria-label="Langkah impor">
            {steps.map((label, i) => (
              <Button key={label} size="sm" variant={i === step ? "primary" : "ghost"} aria-current={i === step ? "step" : undefined} onClick={() => setStep(i)}>
                {i + 1}. {label}
              </Button>
            ))}
          </nav>

          {step === 0 && <ScanReport summary={summary} />}
          {step === 1 && <ConflictReview summary={summary} />}
          {step === 2 && <CustomSnippet snippet={scan.data!.custom_snippet} stripped={summary.stripped_modeled ?? []} unmodeled={summary.unmodeled ?? []} />}
          {step === 3 && (
            <Card>
              <CardHeader title="Cadangan dan jalankan" description="Panel lama tidak diubah atau dihapus." />
              <CardBody>
                <div className="alert alert-warning">
                  <div>
                    <strong>Sebelum migrasi</strong>
                    <p>Migrasi membuat arsip cadangan panel lama, /etc/unbound, dan data yasuradns di /var/backups/yasuradns sebelum mengubah apa pun.</p>
                    <p>"Buat draft" hanya menulis draft, tanpa cadangan dan tanpa menyentuh layanan.</p>
                  </div>
                </div>
                <p>
                  <label><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> Saya paham, buat cadangan sebelum migrasi</label>
                </p>
                <p>
                  <label><input type="checkbox" checked={apply} onChange={(e) => setApply(e.target.checked)} /> Langsung terapkan (Unbound direstart; DNS terhenti beberapa detik)</label>
                </p>
                <Button onClick={() => void run("apply")} disabled={start.isPending || !config.data}>Buat draft</Button>{" "}
                <Button variant="primary" onClick={() => void run("migrate")} disabled={!ack || start.isPending || !config.data}>Jalankan migrasi</Button>
                <p>
                  Alternatif dari konsol server: <code>sudo yasuradns migrate</code> (semi-otomatis) atau <code>sudo yasuradns migrate --yes --apply</code> (otomatis).
                </p>
              </CardBody>
            </Card>
          )}

          <div>
            <Button variant="ghost" disabled={step === 0} onClick={() => setStep(step - 1)}>Sebelumnya</Button>{" "}
            {step < steps.length - 1 && <Button onClick={() => setStep(step + 1)}>Berikutnya</Button>}
          </div>
        </>
      )}

      {jobId && <MigrationStatus jobId={jobId} onShowLog={() => setShowLog(true)} />}
      <JobLogDialog
        jobId={showLog ? jobId : null}
        onClose={closeLog}
        title="Log impor"
        successMessage="Impor selesai"
        failureMessage="Impor gagal"
        keepOpen
      />
    </div>
  );
}
