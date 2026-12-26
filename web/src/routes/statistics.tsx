import { useMemo, useState } from "react";
import { Download, RotateCcw } from "lucide-react";
import { useAuth } from "../lib/auth";
import {
  fmtNum,
  fmtPct,
  hasData,
  RANGES,
  useEventStream,
  useMetrics,
  useStats,
  useStatsClients,
  type Degraded,
  type LiveEvent,
  type Range,
} from "../lib/monitor";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { DonutChart } from "../components/charts/DonutChart";
import { ResponseTimeChart } from "../components/charts/ResponseTimeChart";
import { CachePerfChart, EmptyRange, QueriesChart, ResourceChart } from "../components/stats/charts";
import { ResetStatsDialog } from "../components/stats/ResetStatsDialog";

const rangeLabel: Record<Range, string> = { "1h": "1 jam", "24h": "24 jam", "7d": "7 hari", "30d": "30 hari", "1y": "1 tahun" };

export function DegradedAlert({ d }: { d: Degraded }) {
  return (
    <div className="alert alert-warning" role="alert" data-testid="degraded-alert">
      <div>
        <strong>Statistik Unbound tidak tersedia</strong>
        <p>{d.message} <code>{d.reason}</code>. Angka live ditampilkan sebagai &quot;tidak tersedia&quot;, bukan 0.</p>
      </div>
    </div>
  );
}

function Live({ label, value, unit, hint }: { label: string; value: string; unit?: string; hint?: string }) {
  const na = value === "tidak tersedia";
  return (
    <Card className="stat-card">
      <span className="stat-label">{label}</span>
      <div className="stat-value-row">
        {na ? <Badge tone="neutral">tidak tersedia</Badge> : <span className="stat-value">{value}</span>}
        {!na && unit && <span className="stat-unit">{unit}</span>}
      </div>
      {hint && <p className="stat-hint">{hint}</p>}
    </Card>
  );
}

function GroupTable({ title, data, prefix }: { title: string; data?: Record<string, number>; prefix: string }) {
  const rows = Object.entries(data ?? {}).filter(([k]) => k.startsWith(prefix)).sort((a, b) => b[1] - a[1]);
  return (
    <Card>
      <CardHeader title={title} />
      <CardBody>
        {rows.length === 0 ? (
          <span className="hint">Belum ada data.</span>
        ) : (
          <Table>
            <tbody>
              {rows.map(([k, v]) => (
                <tr key={k}>
                  <td className="mono">{k.slice(prefix.length)}</td>
                  <td className="num">{fmtNum(v)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </CardBody>
    </Card>
  );
}

export function StatisticsPage() {
  const { user } = useAuth();
  const [range, setRange] = useState<Range>("24h");
  const [live, setLive] = useState<LiveEvent | null>(null);
  const [sseDegraded, setSseDegraded] = useState<Degraded | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const { connected } = useEventStream("/api/stats/stream", (ev, data) => {
    if (ev === "stats") {
      setLive(data as LiveEvent);
      setSseDegraded(null);
    } else if (ev === "degraded") setSseDegraded(data as Degraded);
  });
  const stats = useStats(connected ? false : 10_000); // polling fallback while the stream is down
  const metrics = useMetrics(range);
  const clients = useStatsClients();
  const m = metrics.data;
  const points = useMemo(() => m?.points ?? [], [m]);
  const totals = useMemo(() => {
    const t = { queries: 0, allowed: 0, blocked: 0, hits: 0, blHits: 0 };
    for (const p of points) {
      if (!p.unbound_ok) continue;
      t.queries += p.queries;
      t.allowed += p.allowed;
      t.blocked += p.blocked;
      t.hits += p.cache_hits;
      t.blHits += p.blocklist_hits;
    }
    return t;
  }, [points]);
  const degraded = sseDegraded ?? stats.data?.degraded ?? null;
  const unavailable = !!degraded || (stats.data ? !stats.data.unbound_ok : false);
  const num = (v: number | null | undefined, d = 0) => (unavailable || v === null || v === undefined ? "tidak tersedia" : fmtNum(v, d));
  const canReset = user?.role === "noc" || user?.role === "superuser";
  const empty = !!m && (m.empty || !hasData(points));
  const extendedOk = live?.extended_ok ?? stats.data?.extended_ok ?? false;
  const g = stats.data?.groups ?? {};

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Monitor</p>
          <h1>Statistik</h1>
          <p className="page-description">
            Lalu lintas, cache, waktu respons, dan sumber daya resolver. Grafik memakai sampel per menit.
          </p>
        </div>
        <div className="page-header-actions">
          <a className="btn" href={`/api/stats/export?range=${range}`} download>
            <Download size={16} aria-hidden="true" /> Ekspor CSV
          </a>
          {canReset && (
            <Button type="button" variant="danger" onClick={() => setResetOpen(true)}>
              <RotateCcw size={16} aria-hidden="true" /> Reset statistik
            </Button>
          )}
        </div>
      </div>

      {degraded && <DegradedAlert d={degraded} />}

      <div className="stat-grid" data-testid="live-stats">
        <Live label="Query per detik" value={num(live?.qps, 1)} unit="QPS" hint={connected ? "Live (SSE)" : "Menyambung ke stream..."} />
        <Live label="Diblokir per detik" value={num(live?.blocked_per_s, 1)} unit="/s" />
        <Live label="Diizinkan per detik" value={num(live?.allowed_per_s, 1)} unit="/s" />
        <Live label="Cache hit ratio" value={unavailable ? "tidak tersedia" : fmtPct(live?.cache_hit_ratio ?? stats.data?.live?.cache_hit_ratio)} />
      </div>

      <div className="segmented" role="group" aria-label="Rentang waktu">
        {RANGES.map((r) => (
          <button key={r} type="button" className="btn btn-sm" aria-pressed={range === r} onClick={() => setRange(r)}>
            {rangeLabel[r]}
          </button>
        ))}
      </div>

      {metrics.isLoading ? (
        <Spinner label="Memuat grafik..." />
      ) : metrics.isError ? (
        <div className="alert alert-critical">Gagal memuat metrik: {(metrics.error as Error).message}</div>
      ) : empty ? (
        <Card>
          <CardBody><EmptyRange /></CardBody>
        </Card>
      ) : (
        <>
          <div className="dashboard-grid">
            <Card>
              <CardHeader title="Total query" description={`Rentang ${rangeLabel[range]} (resolusi ${m!.step}s)`} />
              <CardBody>
                <div className="total-box" data-testid="total-queries">
                  <strong>{fmtNum(totals.queries)}</strong>
                  <span className="hint">query · {fmtNum(totals.blHits)} hit blocklist · {fmtNum(totals.hits)} cache hit</span>
                </div>
                <QueriesChart points={points} step={m!.step} />
                <p className="hint">Jeda pada garis berarti Unbound tidak dapat dibaca pada saat itu, bukan lalu lintas nol.</p>
              </CardBody>
            </Card>
            <Card>
              <CardHeader title="Diizinkan vs diblokir" />
              <CardBody>
                <DonutChart
                  ariaLabel="Perbandingan query diizinkan dan diblokir"
                  slices={[
                    { label: "Diizinkan", value: totals.allowed, color: "--primary" },
                    { label: "Diblokir", value: totals.blocked, color: "--critical" },
                  ]}
                />
              </CardBody>
            </Card>
          </div>
          <div className="dashboard-grid">
            <Card>
              <CardHeader title="Performa cache" />
              <CardBody><CachePerfChart points={points} step={m!.step} /></CardBody>
            </Card>
            <Card>
              <CardHeader title="Waktu respons" description="p50 / p95 / p99" />
              <CardBody>
                <ResponseTimeChart points={points} step={m!.step} extendedOk={extendedOk} />
                {extendedOk && live && !unavailable && (
                  <p className="hint">Live: p50 {fmtNum(live.p50_ms, 1)} ms · p95 {fmtNum(live.p95_ms, 1)} ms · p99 {fmtNum(live.p99_ms, 1)} ms</p>
                )}
              </CardBody>
            </Card>
          </div>
          <Card>
            <CardHeader title="Sumber daya" description="CPU dan memori Unbound/host" />
            <CardBody><ResourceChart points={points} step={m!.step} /></CardBody>
          </Card>
        </>
      )}

      <Card>
        <CardHeader title="Klien live" description="Permintaan yang sedang diproses per klien." />
        <CardBody>
          {clients.isLoading ? (
            <Spinner />
          ) : !clients.data?.available ? (
            <div className="empty-state" data-testid="clients-unavailable">
              <strong>Tidak tersedia</strong>
              <p>
                {clients.data?.degraded
                  ? clients.data.degraded.message
                  : "Build Unbound ini tidak menampilkan alamat klien pada daftar permintaan, sehingga klien live tidak dapat dihitung."}
              </p>
            </div>
          ) : clients.data.clients.length === 0 ? (
            <span className="hint">Tidak ada permintaan aktif.</span>
          ) : (
            <Table>
              <thead><tr><th>Klien</th><th>Aktif</th></tr></thead>
              <tbody>
                {clients.data.clients.map((c) => (
                  <tr key={c.addr}><td className="mono">{c.addr}</td><td className="num">{c.active}</td></tr>
                ))}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>

      {!unavailable && (
        <div className="dashboard-grid">
          <GroupTable title="Tipe query" data={g.query_types} prefix="num.query.type." />
          <GroupTable title="Kode respons (rcode)" data={g.rcodes} prefix="num.answer.rcode." />
        </div>
      )}

      <ResetStatsDialog open={resetOpen} onClose={() => setResetOpen(false)} canClearHistory={user?.role === "superuser"} />
    </div>
  );
}
