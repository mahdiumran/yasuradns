import { Link } from "@tanstack/react-router";
import { useMemo } from "react";
import { Activity, Cpu, Database, Gauge, ServerCog, ShieldBan } from "lucide-react";
import { useAuth } from "../lib/auth";
import { useAudit, useOverview } from "../lib/queries";
import { fmtNum, fmtPct, formatBytes, formatUptime, hasData, useMetrics } from "../lib/monitor";
import { QueriesChart, EmptyRange, ResourceChart } from "../components/stats/charts";
import { DonutChart } from "../components/charts/DonutChart";
import { formatDateTime } from "../lib/types";
import { Badge } from "../components/ui/badge";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";

export function DashboardPage() {
  const { user } = useAuth();
  const { data, isLoading, isError, error } = useOverview();
  const audit = useAudit();
  const metrics = useMetrics("24h");
  const unboundStatus = data?.unbound?.status ?? "unknown";
  const ok = unboundStatus === "ok";
  const degraded = unboundStatus === "degraded";
  const statsOk = data?.stats_available === true;
  const statusTone = ok ? "success" : degraded ? "warning" : "neutral";
  const statusText = ok ? "Aktif" : degraded ? "Terbatas" : "Belum terhubung";
  const na = <Badge tone="neutral">tidak tersedia</Badge>;
  const res = data?.resources;
  const resOk = !!res?.available && !res?.stale;
  const chartReady = !!metrics.data && !metrics.data.empty && hasData(metrics.data.points);
  const totals = useMemo(() => {
    const t = { queries: 0, allowed: 0, blocked: 0, hits: 0 };
    for (const p of metrics.data?.points ?? []) {
      if (!p.unbound_ok) continue; // gaps are "unknown", not zero traffic
      t.queries += p.queries;
      t.allowed += p.allowed;
      t.blocked += p.blocked;
      t.hits += p.cache_hits;
    }
    return t;
  }, [metrics.data]);

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Ringkasan</p>
          <h1>Dashboard</h1>
          <p className="page-description">
            Selamat datang kembali, {user?.username}. Pantau kondisi resolver dan konfigurasi dari sini.
          </p>
        </div>
        <Badge tone={data?.pending ? "warning" : "neutral"}>
          {data?.pending ? `${data.pending_count} perubahan draft` : "Draft sinkron"}
        </Badge>
      </div>

      {isError && <div className="alert alert-critical">Gagal memuat ringkasan: {(error as Error).message}</div>}

      {isLoading && !data ? (
        <Spinner label="Memuat ringkasan..." />
      ) : (
        <>
          {degraded && (
            <div className="alert alert-warning" role="alert" data-testid="dash-degraded">
              <div>
                <strong>Statistik Unbound tidak tersedia</strong>
                <p>
                  {data?.unbound?.degraded?.message ?? "Unbound tidak dapat dibaca."} Angka QPS dan blokir ditampilkan sebagai
                  &quot;tidak tersedia&quot;, bukan 0.
                </p>
              </div>
            </div>
          )}
          <div className="stat-grid">
            <Card className="stat-card" data-testid="card-unbound">
              <div className="stat-card-top">
                <span className="stat-icon tone-green">
                  <ServerCog size={18} />
                </span>
                <span className="stat-label">Unbound</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{statusText}</span>
                <Badge tone={statusTone}>{ok ? "online" : degraded ? "degraded" : "menunggu"}</Badge>
              </div>
              <p className="stat-hint">
                {ok ? `Uptime ${formatUptime(data?.unbound?.uptime_s)}` : "Uptime tidak tersedia"} · panel {data?.version ?? "—"}
              </p>
            </Card>
            <Card className="stat-card" data-testid="card-qps">
              <div className="stat-card-top">
                <span className="stat-icon tone-blue">
                  <Gauge size={18} />
                </span>
                <span className="stat-label">Query per detik</span>
              </div>
              <div className="stat-value-row">
                {statsOk ? (
                  <>
                    <span className="stat-value">{fmtNum(data?.qps, 1)}</span>
                    <span className="stat-unit">QPS</span>
                  </>
                ) : (
                  na
                )}
              </div>
              <p className="stat-hint">Rata-rata sampel menit terakhir</p>
            </Card>
            <Card className="stat-card" data-testid="card-blocked">
              <div className="stat-card-top">
                <span className="stat-icon tone-amber">
                  <ShieldBan size={18} />
                </span>
                <span className="stat-label">Diblokir 24 jam</span>
              </div>
              <div className="stat-value-row">
                {statsOk ? <span className="stat-value">{fmtNum(data?.blocked_today)}</span> : na}
              </div>
              <p className="stat-hint">Total query yang dihentikan proteksi</p>
            </Card>
            <Card className="stat-card" data-testid="card-blocklist">
              <div className="stat-card-top">
                <span className="stat-icon tone-purple">
                  <Database size={18} />
                </span>
                <span className="stat-label">Entri blocklist</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{fmtNum(data?.blocklist_count)}</span>
              </div>
              <p className="stat-hint">Domain lokal dan sumber aktif</p>
            </Card>
          </div>

          <div className="dashboard-grid dashboard-grid-even">
          <Card data-testid="card-resources">
            <CardHeader
              title="Sumber daya server"
              description={resOk ? "Sampel terbaru · CPU host rata-rata 1 menit." : "Sampel tidak tersedia atau sudah usang (sampler belum berjalan)."}
              action={<Cpu size={18} className="muted-icon" />}
            />
            <CardBody>
              <div className="resource-grid resource-grid-compact resource-grid-fill">
                <div className="resource-item">
                  <span className="resource-label">CPU</span>
                  <strong>{resOk ? `${fmtNum(res?.cpu_pct, 1)}%` : na}</strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Memori (RSS)</span>
                  <strong>{resOk ? formatBytes(res?.rss) : na}</strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Disk</span>
                  <strong>{resOk ? `${formatBytes(res?.disk_used)} / ${formatBytes(res?.disk_total)}` : na}</strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Load / suhu</span>
                  <strong>
                    {resOk ? `${fmtNum(res?.load1, 2)} / ${res?.temp_c == null ? "tanpa sensor" : `${fmtNum(res.temp_c, 0)}°C`}` : na}
                  </strong>
                </div>
              </div>
            </CardBody>
          </Card>
          <Card data-testid="card-stats-preview">
            <CardHeader
              title="Statistik server"
              description="Ringkasan 24 jam terakhir."
              action={<Link to="/statistics" className="btn btn-sm">Statistik lengkap</Link>}
            />
            <CardBody>
              {!statsOk || !chartReady ? (
                <EmptyRange />
              ) : (
                <>
                  <div className="resource-grid resource-grid-compact">
                    <div className="resource-item">
                      <span className="resource-label">Total query</span>
                      <strong>{fmtNum(totals.queries)}</strong>
                    </div>
                    <div className="resource-item">
                      <span className="resource-label">Cache hit</span>
                      <strong>{totals.queries ? fmtPct(totals.hits / totals.queries) : "—"}</strong>
                    </div>
                  </div>
                  <DonutChart
                    ariaLabel="Diizinkan dan diblokir 24 jam"
                    slices={[
                      { label: "Diizinkan", value: totals.allowed, color: "--primary" },
                      { label: "Diblokir", value: totals.blocked, color: "--critical" },
                    ]}
                  />
                </>
              )}
            </CardBody>
          </Card>
          </div>

          <Card>
            <CardHeader
              title="Query 24 jam terakhir"
              description="Total dan diblokir per menit/jam."
              action={<Activity size={18} className="muted-icon" />}
            />
            <CardBody>
              {metrics.isLoading ? (
                <span className="hint">Memuat grafik...</span>
              ) : !chartReady ? (
                <EmptyRange />
              ) : (
                <QueriesChart points={metrics.data!.points} step={metrics.data!.step} height={160} />
              )}
            </CardBody>
          </Card>

          <Card data-testid="card-resource-chart">
            <CardHeader
              title="CPU dan memori 24 jam terakhir"
              description="CPU server (kiri) dan memori yang dipakai Unbound (kanan)."
              action={<Cpu size={18} className="muted-icon" />}
            />
            <CardBody>
              {metrics.isLoading ? (
                <span className="hint">Memuat grafik...</span>
              ) : !chartReady ? (
                <EmptyRange />
              ) : (
                <ResourceChart points={metrics.data!.points} step={metrics.data!.step} height={160} />
              )}
            </CardBody>
          </Card>

          <div className="dashboard-grid dashboard-grid-even">
            <Card>
              <CardHeader title="Status konfigurasi" description="Revisi draft dan yang sudah diterapkan." />
              <CardBody>
                <div className="kv-grid">
                  <div>
                    <span className="kv-label">Draft</span>
                    <strong className="kv-value">Revisi {data?.draft_revision ?? "—"}</strong>
                  </div>
                  <div>
                    <span className="kv-label">Diterapkan</span>
                    <strong className="kv-value">Revisi {data?.applied_revision ?? "—"}</strong>
                  </div>
                  <div>
                    <span className="kv-label">Perubahan tertunda</span>
                    <strong className="kv-value">{data?.pending_count ?? 0} file</strong>
                  </div>
                </div>
                {data?.pending && (
                  <div className="inline-callout">
                    Ada perubahan draft yang belum diterapkan.{" "}
                    <Link to="/maintenance">Tinjau dan terapkan di Maintenance</Link>.
                  </div>
                )}
              </CardBody>
            </Card>
            <Card>
              <CardHeader
                title="Aktivitas terbaru"
                description="Tindakan operator terakhir yang tercatat."
                action={<Activity size={18} className="muted-icon" />}
              />
              <CardBody>
                {audit.isLoading ? (
                  <span className="hint">Memuat aktivitas...</span>
                ) : !audit.data || audit.data.length === 0 ? (
                  <span className="hint">Belum ada aktivitas tercatat.</span>
                ) : (
                  <ul className="activity-list">
                    {audit.data.slice(0, 5).map((a) => (
                      <li key={a.id}>
                        <span className={`activity-dot${a.result === "failed" ? " critical" : ""}`} />
                        <div>
                          <strong>{a.summary || a.action}</strong>
                          <span className="hint">
                            {a.action} · {formatDateTime(a.ts)}
                          </span>
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </CardBody>
            </Card>
          </div>


        </>
      )}
    </div>
  );
}
