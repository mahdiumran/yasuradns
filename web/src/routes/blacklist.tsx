import { useMemo, useState } from "react";
import { Download, Pencil, Plus, RefreshCw, Search, ShieldBan, Trash2 } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api, ApiError } from "../lib/api";
import { invalidateConfig, queryKeys, useBlacklist, useBlocklistRuns } from "../lib/queries";
import { useAuth } from "../lib/auth";
import type { BlacklistEntry, BlacklistResponse, BlocklistRun, BlocklistRunSummary, BulkResponse, Job } from "../lib/types";
import { BulkPasteDialog } from "../components/protection/BulkPasteDialog";
import { ConflictBadge } from "../components/protection/ConflictBadge";
import { DomainTable } from "../components/protection/DomainTable";
import { RunLog } from "../components/protection/RunLog";
import { Button } from "../components/ui/button";
import { Badge } from "../components/ui/badge";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { JobLogDialog } from "../components/jobs/JobLogDialog";
import { errorMessage, exportFilename, formatDateTime, formatNumber, isForbiddenError, isStaleDraftError, downloadCSV } from "../components/protection/utils";

const TERMINAL = ["succeeded", "failed", "cancelled", "rolled_back"];

export function BlacklistPage() {
  const qc = useQueryClient();
  const query = useBlacklist();
  const runsQuery = useBlocklistRuns();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [search, setSearch] = useState("");
  const [domain, setDomain] = useState("");
  const [editId, setEditId] = useState<number | null>(null);
  const [editValue, setEditValue] = useState("");
  const [draftRevision, setDraftRevision] = useState<number | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [logJobId, setLogJobId] = useState<string | null>(null);
  const entries = query.data?.entries ?? [];
  const revision = draftRevision ?? query.data?.draft_revision ?? 0;
  const filtered = useMemo(() => entries.filter((entry) => entry.value.toLowerCase().includes(search.toLowerCase())), [entries, search]);

  const reload = async () => {
    setError("");
    try {
      const data = await api<BlacklistResponse>("/api/blacklist");
      qc.setQueryData(queryKeys.blacklist, data);
      setDraftRevision(data.draft_revision);
      setStale(false);
    } catch (err) { setError(errorMessage(err, "Gagal memuat ulang blacklist.")); }
  };

  const mutate = async (method: string, path: string, body?: unknown) => {
    setError(""); setBusy(true);
    try {
      await api(path, { method, body: body === undefined ? undefined : JSON.stringify(body), draftRevision: revision });
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.blacklist }), invalidateConfig(qc)]);
      setDraftRevision(null); setDomain(""); setEditId(null); toast.success("Perubahan disimpan ke draft");
    } catch (err) {
      if (isStaleDraftError(err)) { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menyimpan lagi."); }
      else if (isForbiddenError(err)) setError("Aksi ini tidak diizinkan untuk peran Anda.");
      else setError(errorMessage(err, "Gagal memperbarui blacklist."));
    } finally { setBusy(false); }
  };

  const submitBulk = async (text: string) => {
    setBulkBusy(true);
    try {
      const data = await api<BulkResponse<BlacklistEntry>>("/api/blacklist/bulk", { method: "POST", body: JSON.stringify({ text }), draftRevision: revision });
      setBulkOpen(false); setDraftRevision(data.draft_revision);
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.blacklist }), invalidateConfig(qc)]);
      toast.success(`${data.added.length} entri ditambahkan; ${data.duplicates.length} duplikat dilewati`);
    } catch (err) {
      if (isStaleDraftError(err)) { setBulkOpen(false); setStale(true); setError("Draft berubah di sesi lain. Muat ulang lalu tempel ulang."); }
      else if (err instanceof ApiError && Array.isArray(err.extra.invalid)) window.dispatchEvent(new CustomEvent("bulk-paste-errors", { detail: err.extra.invalid }));
      else setError(errorMessage(err, "Gagal memproses daftar massal."));
    } finally { setBulkBusy(false); }
  };

  const startBuild = async (fetch: boolean) => {
    setError(""); setBusy(true);
    try {
      const result = await api<{ job_id: string; run_id: number }>("/api/blocklist/update", { method: "POST", body: JSON.stringify({ fetch }) });
      setJob({ id: result.job_id, type: "blocklist.update", status: "queued", actor_id: user?.id ?? 0, created_at: new Date().toISOString() });
      setLogJobId(result.job_id);
      void watchJob(result.job_id);
      toast.info(fetch ? "Pembaruan blocklist dimulai" : "Pembangunan dari snapshot tersimpan dimulai");
    } catch (err) {
      if (isForbiddenError(err)) setError("Aksi ini tidak diizinkan untuk peran Anda.");
      else setError(errorMessage(err, "Gagal memulai pembaruan blocklist."));
    } finally { setBusy(false); }
  };

  const watchJob = async (id: string) => {
    const poll = async () => {
      try {
        const next = await api<Job>(`/api/jobs/${id}`);
        setJob(next);
        if (TERMINAL.includes(next.status)) {
          await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.blocklistRuns }), qc.invalidateQueries({ queryKey: ["overview"] })]);
          return;
        }
      } catch { return; }
      window.setTimeout(() => void poll(), 1000);
    };
    await poll();
  };

  const columns = [
    { id: "value", header: "Domain / URL", cell: (entry: BlacklistEntry) => <div className="protection-domain-cell"><code className="protection-value">{entry.value}</code>{entry.note && <span className="hint">{entry.note}</span>}</div> },
    { id: "kind", header: "Jenis", cell: (entry: BlacklistEntry) => <Badge tone={entry.kind === "url" ? "info" : "neutral"}>{entry.kind === "url" ? "URL" : "Domain"}</Badge> },
    { id: "source", header: "Sumber", cell: (entry: BlacklistEntry) => <span className="inline-actions"><Badge tone="neutral">{entry.source ?? "Manual"}</Badge>{entry.present_in_komdigi && <Badge tone="info">Ada di Komdigi</Badge>}</span> },
    { id: "conflict", header: "Konflik", cell: (entry: BlacklistEntry) => <ConflictBadge conflict={entry.conflict} conflicts={entry.conflicts} context="blacklist" /> },
    { id: "actions", header: "Aksi", width: 108, cell: (entry: BlacklistEntry) => <div className="inline-actions">
      <button type="button" className="icon-btn" aria-label={`Ubah ${entry.value}`} disabled={readOnly || busy} onClick={() => { setEditId(entry.id); setEditValue(entry.value); }}><Pencil size={15} /></button>
      <button type="button" className="icon-btn danger" aria-label={`Hapus ${entry.value}`} disabled={readOnly || busy} onClick={() => { if (window.confirm(`Hapus ${entry.value} dari blacklist?`)) { setBusyId(entry.id); void mutate("DELETE", `/api/blacklist/${entry.id}`).finally(() => setBusyId(null)); } }}>{busyId === entry.id ? <span className="btn-spinner" /> : <Trash2 size={15} />}</button>
    </div> },
  ];

  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Proteksi</p><h1>Blacklist</h1></div></div><Spinner label="Memuat blacklist..." /></div>;
  const summary = job?.result as BlocklistRunSummary | undefined;
  return (
    <div className="page-stack">
      <div className="page-header">
        <div><p className="eyebrow">Proteksi</p><h1>Blacklist</h1><p className="page-description">Daftar domain dan URL lokal yang diblokir. URL tetap disimpan sebagai URL, sementara host-nya dipakai saat pembangunan CDB.</p></div>
        <div className="page-header-actions">
          <Button onClick={() => setBulkOpen(true)} disabled={readOnly}><span aria-hidden="true">↥</span> Tempel massal</Button>
          <Button onClick={() => downloadCSV(exportFilename("blacklist"), [["kind", "value", "note"], ...entries.map((entry) => [entry.kind, entry.value, entry.note ?? ""])])}><Download size={15} /> Ekspor CSV</Button>
          <Button variant="primary" disabled={readOnly || busy} loading={busy} onClick={() => void startBuild(true)}><ShieldBan size={15} /> Bangun &amp; terapkan</Button>
        </div>
      </div>
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} /><div className="alert-content-row"><div><strong>Draft berubah</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      <Card>
        <CardHeader title="Entri blacklist" description={`${entries.length} entri · revisi draft ${revision}${readOnly ? " · mode hanya baca" : ""}`} />
        <CardBody>
          <div className="protection-toolbar">
            <div className="input-with-icon protection-search"><Search size={16} aria-hidden="true" /><Input aria-label="Cari blacklist" placeholder="Cari domain atau URL..." value={search} onChange={(event) => setSearch(event.target.value)} /></div>
            <form className="inline-add-form" onSubmit={(event) => { event.preventDefault(); if (domain.trim()) void mutate("POST", "/api/blacklist", { value: domain.trim() }); }}>
              <Input aria-label="Domain atau URL baru" placeholder="domain.id atau https://site/path" mono value={domain} onChange={(event) => setDomain(event.target.value)} disabled={readOnly || busy} />
              <Button type="submit" variant="primary" disabled={readOnly || busy || !domain.trim()} loading={busy}><Plus size={15} /> Tambah</Button>
            </form>
          </div>
          {query.isError && <div className="alert alert-critical">Gagal memuat blacklist: {(query.error as Error).message}</div>}
          <DomainTable columns={columns} rows={filtered} rowKey={(entry) => entry.id} ariaLabel="Daftar blacklist lokal" isLoading={query.isLoading} emptyTitle={search ? "Tidak ada entri yang cocok." : "Blacklist lokal masih kosong."} emptyHint={search ? "Coba kata pencarian lain." : "Tambahkan domain atau URL untuk memblokirnya."} />
          {editId !== null && <div className="inline-edit-panel"><div><strong>Ubah entri blacklist</strong><span className="hint">Jenis domain/URL ditentukan dari nilainya dan divalidasi server.</span></div><form className="inline-add-form" onSubmit={(event) => { event.preventDefault(); if (editValue.trim()) void mutate("PATCH", `/api/blacklist/${editId}`, { value: editValue.trim() }); }}><Input aria-label="Nilai blacklist yang diubah" mono value={editValue} onChange={(event) => setEditValue(event.target.value)} disabled={readOnly || busy} /><Button type="submit" variant="primary" disabled={readOnly || busy || !editValue.trim()} loading={busy}>Simpan</Button><Button type="button" variant="ghost" onClick={() => setEditId(null)}>Batal</Button></form></div>}
        </CardBody>
      </Card>
      {job && <RunLog job={job} onOpenFullLog={() => setLogJobId(job.id)} />}
      <Card>
        <CardHeader title="Riwayat pembangunan" description="Hasil build/fetch, jumlah sebelum dan sesudah, serta pemeriksaan kesehatan." action={runsQuery.isLoading ? <Spinner label="Memuat..." /> : undefined} />
        <CardBody className="card-body-flush">
          {runsQuery.isError ? <div className="alert alert-critical">Gagal memuat riwayat: {(runsQuery.error as Error).message}</div> : !runsQuery.data?.runs.length ? <div className="empty-state"><p>Belum ada run blocklist.</p><span className="hint">Gunakan “Bangun &amp; terapkan” untuk memulai.</span></div> : (
            <Table><thead><tr><th>Mulai</th><th>Status</th><th>Sumber</th><th>Domain baru</th><th>Sebelumnya</th><th>Kesehatan</th><th>Job</th></tr></thead><tbody>{runsQuery.data.runs.map((run: BlocklistRun) => <tr key={run.id}><td>{formatDateTime(run.started_at)}</td><td><Badge tone={run.status === "succeeded" ? "success" : run.status === "failed" ? "critical" : "info"}>{run.status}</Badge></td><td>{formatNumber(run.source_count)}</td><td>{formatNumber(run.domain_count)}</td><td>{formatNumber(run.prev_count)}</td><td>{run.health || "—"}</td><td><button type="button" className="link-inline" onClick={() => setLogJobId(run.job_id)}>{run.job_id || `Run #${run.id}`}</button></td></tr>)}</tbody></Table>
          )}
        </CardBody>
      </Card>
      <div className="note-row"><span aria-hidden="true">ⓘ</span><p>Run yang gagal tidak mengganti CDB aktif. Jika pemeriksaan pasca-swap gagal, CDB sebelumnya dipulihkan otomatis. Hanya satu CDB sebelumnya disimpan untuk rollback. Daftar lokal disimpan ke draft; build CDB berjalan melalui job dan log live.</p></div>
      {summary?.health === "ok" && <div className="sr-only" aria-live="polite">CDB sehat setelah build.</div>}
      <BulkPasteDialog open={bulkOpen} onClose={() => setBulkOpen(false)} onSubmit={(text) => void submitBulk(text)} title="Tempel massal ke blacklist" description="Satu domain atau URL per baris. Server menjaga jenis entri dan melaporkan baris invalid." existingValues={entries.map((entry) => entry.value)} busy={bulkBusy} />
      <JobLogDialog jobId={logJobId} onClose={() => setLogJobId(null)} />
    </div>
  );
}
