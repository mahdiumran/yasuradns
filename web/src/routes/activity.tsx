import { useMemo, useState } from "react";
import { dedupeActivity, useActivity } from "../lib/monitor";
import { Button } from "../components/ui/button";
import { Card, CardBody } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";
import { JobLogDialog } from "../components/jobs/JobLogDialog";
import { Timeline, kindLabel } from "../components/activity/Timeline";

const KINDS = ["event", "audit", "job"] as const;

export function ActivityPage() {
  const [kinds, setKinds] = useState<string[]>([]);
  const [jobId, setJobId] = useState<string | null>(null);
  const q = useActivity(kinds);
  const items = useMemo(() => dedupeActivity(q.data?.pages ?? []), [q.data]);
  const toggle = (k: string) => setKinds((cur) => (cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k]));
  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Monitor</p>
          <h1>Aktivitas</h1>
          <p className="page-description">Event sistem, audit tindakan operator, dan job dalam satu linimasa.</p>
        </div>
      </div>
      <div className="segmented" role="group" aria-label="Filter jenis">
        <button type="button" className="btn btn-sm" aria-pressed={kinds.length === 0} onClick={() => setKinds([])}>Semua</button>
        {KINDS.map((k) => (
          <button key={k} type="button" className="btn btn-sm" aria-pressed={kinds.includes(k)} onClick={() => toggle(k)}>
            {kindLabel[k]}
          </button>
        ))}
      </div>
      <Card>
        <CardBody>
          {q.isLoading ? (
            <Spinner />
          ) : q.isError ? (
            <div className="alert alert-critical">Gagal memuat aktivitas: {(q.error as Error).message}</div>
          ) : items.length === 0 ? (
            <div className="empty-state" data-testid="activity-empty">
              <strong>Belum ada aktivitas</strong>
              <p>Tidak ada catatan untuk filter ini.</p>
            </div>
          ) : (
            <>
              <Timeline items={items} onOpenJob={setJobId} />
              {q.hasNextPage ? (
                <Button type="button" loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
                  Muat lebih banyak
                </Button>
              ) : (
                <p className="hint">Akhir riwayat.</p>
              )}
            </>
          )}
        </CardBody>
      </Card>
      <JobLogDialog jobId={jobId} onClose={() => setJobId(null)} />
    </div>
  );
}
