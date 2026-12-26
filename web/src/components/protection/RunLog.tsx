import type { BlocklistRunSummary, Job } from "../../lib/types";
import { Badge } from "../ui/badge";
import { formatNumber } from "./utils";

export function RunLog({
  job,
  onOpenFullLog,
}: {
  job: Job | null;
  onOpenFullLog?: () => void;
}) {
  if (!job) return null;
  const result = job.result as BlocklistRunSummary | undefined;
  const status = job.status;
  const tone = status === "succeeded" ? "success" : status === "failed" || status === "rolled_back" ? "critical" : "info";
  const label = status === "succeeded" ? "Berhasil" : status === "failed" || status === "rolled_back" ? "Gagal" : "Berjalan";
  return (
    <section className="run-log-card" aria-live="polite" data-testid="blocklist-run-state">
      <div className="run-log-heading">
        <div>
          <h3>Pembangunan blocklist</h3>
          <p className="hint">Job <code>{job.id}</code></p>
        </div>
        <Badge tone={tone}>{label}</Badge>
      </div>
      {(result?.domain_count !== undefined || result?.prev_count !== undefined) && (
        <div className="run-log-summary">
          <span>Domain saat ini <strong>{formatNumber(result.domain_count)}</strong></span>
          <span>Sebelumnya <strong>{formatNumber(result.prev_count)}</strong></span>
          <span>Sumber <strong>{formatNumber(result.source_count)}</strong></span>
          {result.health && <span>Kesehatan <strong>{result.health}</strong></span>}
        </div>
      )}
      {result?.rolled_back && (
        <div className="alert alert-warning"><strong>CDB sebelumnya dipulihkan.</strong> DB aktif dikembalikan karena pemeriksaan pasca-swap gagal.</div>
      )}
      {result?.error && <div className="alert alert-critical" role="alert">{result.error}</div>}
      {result?.evidence && <p className="hint">Bukti validasi/rollback: <code>{result.evidence}</code></p>}
      <div className="run-log-actions">
        <span className="hint">Log per langkah tersedia melalui stream job.</span>
        {onOpenFullLog && <button className="link-inline" type="button" onClick={onOpenFullLog}>Buka log lengkap</button>}
      </div>
    </section>
  );
}
