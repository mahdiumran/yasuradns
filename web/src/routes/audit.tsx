import { Fragment, useMemo, useState } from "react";
import { Navigate } from "@tanstack/react-router";
import { Badge } from "../components/ui/badge";
import { Card, CardBody } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { JobLogDialog } from "../components/jobs/JobLogDialog";
import { useAuth } from "../lib/auth";
import { useAudit } from "../lib/queries";
import { formatDateTime, type AuditEntry } from "../lib/types";

const LIMITS = [100, 500, 1000] as const;

function pretty(raw?: string): string {
  if (!raw) return "—";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function matches(e: AuditEntry, q: string): boolean {
  return [e.action, e.actor, e.ip, e.summary, e.entity, e.entity_id, e.result].some((v) => v?.toLowerCase().includes(q));
}

export function AuditPage() {
  const { user } = useAuth();
  const [limit, setLimit] = useState<number>(100);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const q = useAudit(limit);
  const rows = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return (q.data ?? []).filter((e) => !f || matches(e, f));
  }, [q.data, filter]);
  if (user && user.role !== "superuser") return <Navigate to="/" replace />;
  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Audit</h1>
          <p className="page-description">Jejak setiap perubahan: siapa, dari IP mana, apa yang diubah, dan hasilnya.</p>
        </div>
      </div>
      <Card>
        <CardBody>
          <div className="protection-toolbar">
            <Input aria-label="Saring audit" placeholder="Saring aksi, pengguna, IP, ringkasan..." value={filter} onChange={(e) => setFilter(e.target.value)} />
            <div className="segmented" role="group" aria-label="Jumlah baris">
              {LIMITS.map((n) => (
                <button key={n} type="button" className="btn btn-sm" aria-pressed={limit === n} onClick={() => setLimit(n)}>
                  {n} terakhir
                </button>
              ))}
            </div>
          </div>
          {q.isLoading ? (
            <Spinner />
          ) : q.isError ? (
            <div className="alert alert-critical">Gagal memuat audit: {(q.error as Error).message}</div>
          ) : rows.length === 0 ? (
            <div className="empty-state" data-testid="audit-empty">
              <strong>Tidak ada catatan</strong>
              <p>Tidak ada audit yang cocok dengan saringan ini.</p>
            </div>
          ) : (
            <Table aria-label="Log audit">
              <thead>
                <tr><th>Waktu</th><th>Pengguna</th><th>IP</th><th>Aksi</th><th>Ringkasan</th><th>Hasil</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <Fragment key={e.id}>
                    <tr>
                      <td>{formatDateTime(e.ts)}</td>
                      <td>{e.actor || (e.actor_id ? `#${e.actor_id}` : "sistem")}</td>
                      <td>{e.ip || "—"}</td>
                      <td><code>{e.action}</code></td>
                      <td>{e.summary || [e.entity, e.entity_id].filter(Boolean).join(" ") || "—"}</td>
                      <td>{e.result ? <Badge tone={e.result === "ok" ? "success" : e.result === "failed" ? "critical" : "neutral"}>{e.result}</Badge> : "—"}</td>
                      <td>
                        {e.job_id && <button type="button" className="link-inline" onClick={() => setJobId(e.job_id!)}>Log job</button>}{" "}
                        {(e.before_json || e.after_json) && (
                          <button type="button" className="link-inline" aria-expanded={open === e.id} onClick={() => setOpen(open === e.id ? null : e.id)}>
                            {open === e.id ? "Tutup" : "Sebelum/sesudah"}
                          </button>
                        )}
                      </td>
                    </tr>
                    {open === e.id && (
                      <tr>
                        <td colSpan={7}>
                          <div className="kv-grid">
                            <div><strong>Sebelum</strong><pre className="dns-preview-code">{pretty(e.before_json)}</pre></div>
                            <div><strong>Sesudah</strong><pre className="dns-preview-code">{pretty(e.after_json)}</pre></div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>
      <JobLogDialog jobId={jobId} onClose={() => setJobId(null)} />
    </div>
  );
}
