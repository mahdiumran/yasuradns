import { Link } from "@tanstack/react-router";
import { Activity, Database, Gauge, Globe2, History, ServerCog, ShieldBan, ShieldCheck } from "lucide-react";
import { useAuth } from "../lib/auth";
import { useAudit, useOverview } from "../lib/queries";
import { formatDateTime } from "../lib/types";
import { Badge } from "../components/ui/badge";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";

function metric(value: number | undefined, suffix = ""): string {
  if (value === undefined) return "—";
  return `${value.toLocaleString("id-ID")}${suffix}`;
}

export function DashboardPage() {
  const { user } = useAuth();
  const { data, isLoading, isError, error } = useOverview();
  const audit = useAudit();
  const unboundStatus = data?.unbound?.status ?? "unknown";
  const statusTone = unboundStatus === "up" ? "success" : unboundStatus === "down" ? "critical" : "neutral";
  const statusText = unboundStatus === "up" ? "Aktif" : unboundStatus === "down" ? "Berhenti" : "Belum terhubung";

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
          <div className="stat-grid">
            <Card className="stat-card">
              <div className="stat-card-top">
                <span className="stat-icon tone-green">
                  <ServerCog size={18} />
                </span>
                <span className="stat-label">Unbound</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{statusText}</span>
                <Badge tone={statusTone}>{unboundStatus === "up" ? "online" : unboundStatus === "down" ? "offline" : "menunggu"}</Badge>
              </div>
              <p className="stat-hint">Versi panel {data?.version ?? "—"}</p>
            </Card>
            <Card className="stat-card">
              <div className="stat-card-top">
                <span className="stat-icon tone-blue">
                  <Gauge size={18} />
                </span>
                <span className="stat-label">Query per detik</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{metric(data?.qps)}</span>
                <span className="stat-unit">QPS</span>
              </div>
              <p className="stat-hint">Rata-rata lalu lintas resolver saat ini</p>
            </Card>
            <Card className="stat-card">
              <div className="stat-card-top">
                <span className="stat-icon tone-amber">
                  <ShieldBan size={18} />
                </span>
                <span className="stat-label">Diblokir hari ini</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{metric(data?.blocked_today)}</span>
              </div>
              <p className="stat-hint">Total query yang dihentikan proteksi</p>
            </Card>
            <Card className="stat-card">
              <div className="stat-card-top">
                <span className="stat-icon tone-purple">
                  <Database size={18} />
                </span>
                <span className="stat-label">Entri blocklist</span>
              </div>
              <div className="stat-value-row">
                <span className="stat-value">{metric(data?.blocklist_count)}</span>
              </div>
              <p className="stat-hint">Domain lokal dan sumber aktif</p>
            </Card>
          </div>

          <div className="dashboard-grid">
            <Card>
              <CardHeader
                title="Alur konfigurasi"
                description="Draft tidak pernah langsung mengubah layanan sebelum diterapkan."
                action={<History size={18} className="muted-icon" />}
              />
              <CardBody>
                <ol className="flow-steps">
                  <li>
                    <span className="flow-num">1</span>
                    <div>
                      <strong>Ubah draft</strong>
                      <p>Kelola Lamanlabuh dan pengaturan lain. Revisi draft akan bertambah otomatis.</p>
                    </div>
                  </li>
                  <li>
                    <span className="flow-num">2</span>
                    <div>
                      <strong>Tinjau diff</strong>
                      <p>Periksa file yang berubah dan kebutuhan aktivasi Unbound (reload atau restart).</p>
                    </div>
                  </li>
                  <li>
                    <span className="flow-num">3</span>
                    <div>
                      <strong>Terapkan atau kembalikan</strong>
                      <p>Penerapan divalidasi dan dicatat sebagai revisi yang dapat diterapkan ulang.</p>
                    </div>
                  </li>
                </ol>
                <div className="quick-links">
                  <Link to="/lamanlabuh" className="btn btn-primary">
                    <Globe2 size={16} aria-hidden="true" /> Kelola IP sinkhole
                  </Link>
                  <Link to="/config/history" className="btn">
                    <History size={16} aria-hidden="true" /> Versi tersimpan
                  </Link>
                </div>
              </CardBody>
            </Card>

            <div className="stack-sm">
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
                    <div>
                      <span className="kv-label">Sumber daya</span>
                      <strong className="kv-value">
                        {data?.resources?.cpu_pct ? `${data.resources.cpu_pct}% CPU` : "Menunggu metrik"}
                      </strong>
                    </div>
                  </div>
                  {data?.pending && (
                    <div className="inline-callout">
                      Ada perubahan draft yang belum diterapkan. Gunakan tray di atas untuk melihat diff atau
                      menerapkan.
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
          </div>

          <Card>
            <CardHeader title="Resource" description="Metrik CPU, memori, dan disk akan aktif setelah pemantauan dipasang." />
            <CardBody>
              <div className="resource-grid">
                <div className="resource-item">
                  <span className="resource-label">CPU</span>
                  <strong>{data?.resources?.cpu_pct ? `${data.resources.cpu_pct}%` : "—"}</strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Memori (RSS)</span>
                  <strong>{data?.resources?.rss ? `${Math.round(data.resources.rss / 1024 / 1024)} MB` : "—"}</strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Disk terpakai</span>
                  <strong>
                    {data?.resources?.disk_used ? `${Math.round(data.resources.disk_used / 1024 / 1024)} MB` : "—"}
                  </strong>
                </div>
                <div className="resource-item">
                  <span className="resource-label">Proteksi</span>
                  <strong>
                    <ShieldCheck size={16} aria-hidden="true" /> siap bila fitur diaktifkan
                  </strong>
                </div>
              </div>
            </CardBody>
          </Card>

        </>
      )}
    </div>
  );
}
