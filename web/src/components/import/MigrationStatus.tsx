import { Link } from "@tanstack/react-router";
import { useJobPoll } from "../../lib/queries";
import type { ImportResult } from "../../lib/types";
import { Button } from "../ui/button";
import { Card, CardBody, CardHeader } from "../ui/card";

export function MigrationStatus({ jobId, onShowLog }: { jobId: string; onShowLog: () => void }) {
  const job = useJobPoll(jobId, true).data;
  const result = (job?.result ?? {}) as ImportResult;
  const done = job?.status === "succeeded";
  const failed = job?.status === "failed";
  return (
    <Card data-testid="import-status">
      <CardHeader title="Status" action={<Button size="sm" onClick={onShowLog}>Lihat log</Button>} />
      <CardBody>
        {!done && !failed && <p role="status">Sedang berjalan...</p>}
        {done && (
          <div className="alert alert-info" role="status">
            <div>
              <strong>{result.applied ? "Migrasi selesai dan diterapkan." : `Draft revisi ${result.draft_revision} dibuat.`}</strong>
              {!result.applied && <p>Tinjau draft di halaman terkait, lalu terapkan dari <Link to="/maintenance">Maintenance</Link>.</p>}
            </div>
          </div>
        )}
        {failed && <div className="alert alert-critical" role="alert">{job?.error}</div>}
        {result.warnings?.map((w, i) => <p key={i}>{w}</p>)}
        {result.backup_path && <p>Cadangan: <code data-testid="import-backup-path">{result.backup_path}</code></p>}
        {result.rollback_hint && (
          <div className="dns-preview"><pre data-testid="import-rollback">{result.rollback_hint}</pre></div>
        )}
      </CardBody>
    </Card>
  );
}
