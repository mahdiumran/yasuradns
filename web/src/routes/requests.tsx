import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { useRequestSnapshot } from "../lib/monitor";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";
import { RequestTable } from "../components/requests/RequestTable";
import { StreamPanel } from "../components/requests/StreamPanel";
import { DegradedAlert } from "./statistics";

export function RequestsPage() {
  const [auto, setAuto] = useState(true);
  const snap = useRequestSnapshot(auto);
  const d = snap.data;
  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Monitor</p>
          <h1>Permintaan</h1>
          <p className="page-description">Snapshot permintaan yang sedang diproses Unbound dan, bila diaktifkan, tail query live.</p>
        </div>
        <div className="page-header-actions">
          <Button type="button" onClick={() => setAuto((a) => !a)} aria-pressed={auto}>
            Auto-refresh {auto ? "aktif" : "mati"}
          </Button>
          <Button type="button" onClick={() => void snap.refetch()} loading={snap.isFetching}>
            <RefreshCw size={16} aria-hidden="true" /> Segarkan
          </Button>
        </div>
      </div>
      {snap.isError && <div className="alert alert-critical">Gagal memuat snapshot: {(snap.error as Error).message}</div>}
      {d?.degraded && <DegradedAlert d={d.degraded} />}
      <Card>
        <CardHeader
          title="Snapshot permintaan aktif"
          description={d ? `Diambil ${new Date(d.collected_at).toLocaleTimeString("id-ID")}` : undefined}
          action={d && <Badge tone="neutral">{d.requests.length} baris</Badge>}
        />
        <CardBody>
          {snap.isLoading ? (
            <Spinner />
          ) : d?.degraded ? (
            <span className="hint">Snapshot tidak tersedia saat Unbound tidak dapat dibaca.</span>
          ) : (
            <RequestTable rows={d?.requests ?? []} />
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Streaming query live" description="Opt-in; membaca log query Unbound." />
        <CardBody>
          {snap.isLoading ? <Spinner /> : <StreamPanel enabled={!!d?.streaming.enabled} message={d?.streaming.message} />}
        </CardBody>
      </Card>
    </div>
  );
}
