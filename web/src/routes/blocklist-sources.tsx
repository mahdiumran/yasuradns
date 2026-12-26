import { useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Plus, RefreshCw, ShieldCheck, TestTube2, Trash2 } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api } from "../lib/api";
import { invalidateConfig, queryKeys, useBlocklistSources } from "../lib/queries";
import { useAuth } from "../lib/auth";
import type { BlocklistSource, BlocklistSourcesResponse, SourceTestResult } from "../lib/types";
import { SourceForm } from "../components/protection/SourceForm";
import { SourceStatusBadge, SourceTestResultState } from "../components/protection/SourceTestResult";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { errorMessage, formatDateTime, formatNumber, isForbiddenError, isStaleDraftError } from "../components/protection/utils";

export function BlocklistSourcesPage() {
  const qc = useQueryClient();
  const query = useBlocklistSources();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [revision, setRevision] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const [results, setResults] = useState<Record<number, SourceTestResult>>({});
  const sources = [...(query.data?.sources ?? [])].sort((a, b) => a.sort - b.sort || a.id - b.id);
  const currentRevision = revision ?? query.data?.draft_revision ?? 0;

  const reload = async () => {
    setError("");
    try {
      const data = await api<BlocklistSourcesResponse>("/api/blocklist/sources");
      qc.setQueryData(queryKeys.blocklistSources, data);
      setRevision(data.draft_revision);
      setStale(false);
    } catch (err) { setError(errorMessage(err, "Gagal memuat ulang sumber.")); }
  };

  const mutate = async (method: string, path: string, body?: unknown) => {
    setError(""); setBusy(true);
    try {
      await api(path, { method, body: body === undefined ? undefined : JSON.stringify(body), draftRevision: currentRevision });
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.blocklistSources }), invalidateConfig(qc)]);
      setRevision(null);
      toast.success("Sumber disimpan ke draft");
      setAdding(false);
    } catch (err) {
      if (isStaleDraftError(err)) { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum mengubah sumber."); }
      else if (isForbiddenError(err)) setError("Aksi ini tidak diizinkan untuk peran Anda.");
      else setError(errorMessage(err, "Gagal memperbarui sumber."));
    } finally { setBusy(false); }
  };

  const testSource = async (source: BlocklistSource) => {
    setBusyId(source.id); setError("");
    try {
      const result = await api<SourceTestResult>(`/api/blocklist/sources/${source.id}/test`, { method: "POST", body: "{}" });
      setResults((current) => ({ ...current, [source.id]: result }));
      await qc.invalidateQueries({ queryKey: queryKeys.blocklistSources });
      toast[result.ok ? "success" : "error"](result.ok ? "Uji sumber berhasil" : "Uji sumber gagal");
    } catch (err) { setError(errorMessage(err, "Gagal menguji sumber.")); }
    finally { setBusyId(null); }
  };

  const move = async (source: BlocklistSource, delta: -1 | 1) => {
    const index = sources.findIndex((item) => item.id === source.id);
    const target = sources[index + delta];
    if (!target) return;
    const sourceSort = source.sort;
    const targetSort = target.sort;
    setBusy(true); setError("");
    try {
      const [left, right] = await Promise.all([
        api(`/api/blocklist/sources/${source.id}`, { method: "PATCH", draftRevision: currentRevision, body: JSON.stringify({ sort: targetSort }) }),
        api(`/api/blocklist/sources/${target.id}`, { method: "PATCH", draftRevision: currentRevision + 1, body: JSON.stringify({ sort: sourceSort }) }),
      ]);
      void left; void right;
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.blocklistSources }), invalidateConfig(qc)]);
      setRevision(null);
    } catch (err) {
      if (isStaleDraftError(err)) { setStale(true); setError("Urutan tidak disimpan karena draft berubah. Muat ulang lalu coba lagi."); }
      else setError(errorMessage(err, "Gagal mengubah urutan sumber."));
    } finally { setBusy(false); }
  };

  useEffect(() => {
    if (query.data && revision === null) setRevision(query.data.draft_revision);
  }, [query.data, revision]);

  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Proteksi</p><h1>Sumber Blocklist</h1></div></div><Spinner label="Memuat sumber blocklist..." /></div>;

  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Proteksi</p><h1>Sumber Blocklist</h1><p className="page-description">Urutkan, aktifkan, dan uji feed blocklist. Setiap fetch dibatasi dan divalidasi sebelum hasilnya dapat menggantikan CDB aktif.</p></div><Button variant="primary" onClick={() => setAdding((value) => !value)} disabled={readOnly || busy}><Plus size={16} /> Tambah sumber</Button></div>
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} /><div className="alert-content-row"><div><strong>Draft berubah</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      {adding && <Card><CardHeader title="Tambah sumber HTTPS" description="URL, status aktif, dan urutan disimpan dalam draft." /><CardBody><SourceForm onCancel={() => setAdding(false)} busy={busy} disabled={readOnly} error={error} onSubmit={(input) => void mutate("POST", "/api/blocklist/sources", input)} /></CardBody></Card>}
      <Card>
        <CardHeader title="Sumber yang dikonfigurasi" description={`${sources.length} sumber · draft revisi ${currentRevision}${readOnly ? " · mode hanya baca" : ""}`} action={<ShieldCheck size={18} className="muted-icon" />} />
        <CardBody className="card-body-flush">
          {query.isError ? <div className="alert alert-critical">Gagal memuat sumber: {(query.error as Error).message}</div> : sources.length === 0 ? <div className="empty-state"><p>Belum ada sumber blocklist.</p><span className="hint">Tambahkan URL feed HTTPS yang dapat diakses oleh appliance.</span></div> : (
            <Table aria-label="Sumber blocklist"><thead><tr><th>Urutan</th><th>URL</th><th>Aktif</th><th>Status terakhir</th><th>Terakhir diperiksa</th><th>Aksi</th></tr></thead><tbody>{sources.map((source, index) => (
              <tr key={source.id}>
                <td><div className="source-order"><span>#{index + 1}</span><div className="source-order-actions"><button className="icon-btn" type="button" aria-label={`Naikkan ${source.url}`} disabled={readOnly || busy || index === 0} onClick={() => void move(source, -1)}><ArrowUp size={14} /></button><button className="icon-btn" type="button" aria-label={`Turunkan ${source.url}`} disabled={readOnly || busy || index === sources.length - 1} onClick={() => void move(source, 1)}><ArrowDown size={14} /></button></div></div></td>
                <td><code className="source-url">{source.url}</code></td>
                <td><button type="button" className={`source-enabled${source.enabled ? " enabled" : ""}`} role="switch" aria-checked={source.enabled} aria-label={`${source.enabled ? "Nonaktifkan" : "Aktifkan"} ${source.url}`} disabled={readOnly || busy} onClick={() => void mutate("PATCH", `/api/blocklist/sources/${source.id}`, { enabled: !source.enabled })}>{source.enabled ? "Aktif" : "Nonaktif"}</button></td>
                <td><SourceStatusBadge status={source.last_status} /></td>
                <td>{source.last_checked_at ? formatDateTime(source.last_checked_at) : "—"}</td>
                <td><div className="inline-actions"><Button size="sm" onClick={() => void testSource(source)} loading={busyId === source.id} disabled={readOnly || busy}><TestTube2 size={14} /> Uji</Button><button type="button" className="icon-btn danger" aria-label={`Hapus sumber ${source.url}`} disabled={readOnly || busy} onClick={() => { if (window.confirm(`Hapus sumber ${source.url}?`)) void mutate("DELETE", `/api/blocklist/sources/${source.id}`); }}><Trash2 size={15} /></button></div></td>
              </tr>
            ))}</tbody></Table>
          )}
        </CardBody>
      </Card>
      {sources.filter((source) => results[source.id]).map((source) => <Card key={`test-${source.id}`}><CardHeader title={`Hasil uji: ${source.url}`} description="Hasil fetch sesaat; status ringkas tersimpan di sumber." /><CardBody><SourceTestResultState result={results[source.id]} /></CardBody></Card>)}
      <Card><CardHeader title="Validasi & keselamatan" description="Kegagalan fetch tidak pernah langsung mengubah DB aktif." /><CardBody><ul className="validation-list"><li>Fetch memakai HTTPS, batas ukuran, timeout, dan host yang diizinkan.</li><li>Konten dinormalisasi dan deduplikasi; baris invalid/halaman HTML ditolak.</li><li>Build dan validasi dilakukan di staging sebelum swap atomik. Jika probe pasca-swap gagal, CDB sebelumnya dipulihkan.</li><li>Data hasil uji sumber menunjukkan jumlah domain, bytes, latensi, HTTP status, dan pratinjau hingga 100 baris yang ditolak.</li><li>Latensi/ukuran tes tidak dipersistenkan pada API sumber saat ini; hasil lengkap tersedia pada kartu uji sesi ini.</li></ul></CardBody></Card>
    </div>
  );
}
