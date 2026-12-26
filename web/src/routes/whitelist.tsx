import { useCallback, useMemo, useState } from "react";
import { Download, Pencil, Plus, RefreshCw, Save, Search, Trash2 } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api, ApiError } from "../lib/api";
import { invalidateConfig, queryKeys, useWhitelist } from "../lib/queries";
import type { BulkResponse, WhitelistEntry, WhitelistResponse } from "../lib/types";
import { useAuth } from "../lib/auth";
import { BulkPasteDialog } from "../components/protection/BulkPasteDialog";
import { ConflictBadge } from "../components/protection/ConflictBadge";
import { DomainTable } from "../components/protection/DomainTable";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";
import { errorMessage, exportFilename, isForbiddenError, isStaleDraftError, downloadCSV } from "../components/protection/utils";

export function WhitelistPage() {
  const qc = useQueryClient();
  const query = useWhitelist();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [search, setSearch] = useState("");
  const [draftRevision, setDraftRevision] = useState<number | null>(null);
  const [domain, setDomain] = useState("");
  const [editId, setEditId] = useState<number | null>(null);
  const [editDomain, setEditDomain] = useState("");
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const entries = query.data?.entries ?? [];
  const revision = draftRevision ?? query.data?.draft_revision ?? 0;
  const filtered = useMemo(() => entries.filter((entry) => entry.domain.toLowerCase().includes(search.toLowerCase())), [entries, search]);

  const reload = useCallback(async () => {
    setError("");
    try {
      const data = await api<WhitelistResponse>("/api/whitelist");
      qc.setQueryData(queryKeys.whitelist, data);
      setDraftRevision(data.draft_revision);
      setStale(false);
    } catch (err) { setError(errorMessage(err, "Gagal memuat ulang whitelist.")); }
  }, [qc]);

  const mutate = async (method: string, path: string, body?: unknown, revisionOverride?: number) => {
    setError("");
    setBusy(true);
    try {
      await api(path, {
        method,
        body: body === undefined ? undefined : JSON.stringify(body),
        draftRevision: revisionOverride ?? revision,
      });
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.whitelist }), invalidateConfig(qc)]);
      setDraftRevision(null);
      setDomain("");
      setEditId(null);
      toast.success("Perubahan disimpan ke draft");
    } catch (err) {
      if (isStaleDraftError(err)) { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum mengubah data lagi."); }
      else if (isForbiddenError(err)) setError("Aksi ini tidak diizinkan untuk peran Anda.");
      else setError(errorMessage(err, "Gagal memperbarui whitelist."));
    } finally { setBusy(false); }
  };

  const submitBulk = async (text: string) => {
    setBulkBusy(true);
    try {
      const data = await api<BulkResponse<WhitelistEntry>>("/api/whitelist/bulk", {
        method: "POST", body: JSON.stringify({ text }), draftRevision: revision,
      });
      setBulkOpen(false);
      setDraftRevision(data.draft_revision);
      await Promise.all([qc.invalidateQueries({ queryKey: queryKeys.whitelist }), invalidateConfig(qc)]);
      toast.success(`${data.added.length} domain ditambahkan; ${data.duplicates.length} duplikat dilewati`);
    } catch (err) {
      if (isStaleDraftError(err)) { setBulkOpen(false); setStale(true); setError("Draft berubah di sesi lain. Muat ulang lalu tempel ulang."); }
      else if (err instanceof ApiError && Array.isArray(err.extra.invalid)) {
        window.dispatchEvent(new CustomEvent("bulk-paste-errors", { detail: err.extra.invalid }));
      } else setError(errorMessage(err, "Gagal memproses daftar massal."));
    } finally { setBulkBusy(false); }
  };

  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Proteksi</p><h1>Whitelist</h1></div></div><Spinner label="Memuat whitelist..." /></div>;

  const columns = [
    { id: "domain", header: "Domain", cell: (entry: WhitelistEntry) => <code className="protection-value">{entry.domain}</code> },
    { id: "semantics", header: "Cakupan", cell: () => <span className="badge badge-info">Subtree</span> },
    { id: "conflict", header: "Konflik", cell: (entry: WhitelistEntry) => <ConflictBadge conflict={entry.conflict} conflicts={entry.conflicts} /> },
    { id: "note", header: "Catatan", cell: (entry: WhitelistEntry) => entry.note || <span className="hint">—</span> },
    { id: "actions", header: "Aksi", width: 116, cell: (entry: WhitelistEntry) => (
      <div className="inline-actions">
        <button className="icon-btn" type="button" aria-label={`Ubah ${entry.domain}`} title="Ubah" disabled={readOnly || busy} onClick={() => { setEditId(entry.id); setEditDomain(entry.domain); }}><Pencil size={15} /></button>
        <button className="icon-btn danger" type="button" aria-label={`Hapus ${entry.domain}`} title="Hapus" disabled={readOnly || busy} onClick={() => {
          if (window.confirm(`Hapus ${entry.domain} dari whitelist?`)) { setBusyId(entry.id); void mutate("DELETE", `/api/whitelist/${entry.id}`).finally(() => setBusyId(null)); }
        }}>{busyId === entry.id ? <span className="btn-spinner" /> : <Trash2 size={15} />}</button>
      </div>
    ) },
  ];

  return (
    <div className="page-stack">
      <div className="page-header">
        <div><p className="eyebrow">Proteksi</p><h1>Whitelist</h1><p className="page-description">Domain di sini selalu diizinkan. Entri berlaku untuk domain dan seluruh subdomainnya; perubahan tersimpan sebagai draft hingga diterapkan.</p></div>
        <div className="page-header-actions">
          <Button onClick={() => setBulkOpen(true)} disabled={readOnly}><span aria-hidden="true">↥</span> Tempel massal</Button>
          <Button onClick={() => downloadCSV(exportFilename("whitelist"), [["domain", "note"], ...entries.map((entry) => [entry.domain, entry.note ?? ""])])}><Download size={15} /> Ekspor CSV</Button>
        </div>
      </div>
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} aria-hidden="true" /><div className="alert-content-row"><div><strong>Data draft usang</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      <Card>
        <CardHeader title="Domain yang diizinkan" description={`${entries.length} entri · draft revisi ${revision}${readOnly ? " · mode hanya baca" : ""}`} />
        <CardBody>
          <div className="protection-toolbar">
            <div className="input-with-icon protection-search"><Search size={16} aria-hidden="true" /><Input aria-label="Cari domain whitelist" placeholder="Cari domain..." value={search} onChange={(event) => setSearch(event.target.value)} /></div>
            <form className="inline-add-form" onSubmit={(event) => { event.preventDefault(); if (domain.trim()) void mutate("POST", "/api/whitelist", { domain: domain.trim() }); }}>
              <Input aria-label="Domain baru" placeholder="mis. layanan.example.id" mono value={domain} onChange={(event) => setDomain(event.target.value)} disabled={readOnly || busy} />
              <Button type="submit" variant="primary" disabled={readOnly || busy || !domain.trim()} loading={busy}><Plus size={15} /> Tambah domain</Button>
            </form>
          </div>
          {query.isError && <div className="alert alert-critical" role="alert">Gagal memuat whitelist: {(query.error as Error).message}</div>}
          <DomainTable columns={columns} rows={filtered} rowKey={(entry) => entry.id} ariaLabel="Daftar whitelist" isLoading={query.isLoading} emptyTitle={search ? "Tidak ada domain yang cocok." : "Whitelist masih kosong."} emptyHint={search ? "Coba kata pencarian lain." : "Tambahkan domain atau gunakan tempel massal."} />
          {editId !== null && (
            <div className="inline-edit-panel">
              <div><strong>Ubah domain whitelist</strong><span className="hint">Perubahan akan masuk ke draft.</span></div>
              <form className="inline-add-form" onSubmit={(event) => { event.preventDefault(); if (editDomain.trim()) void mutate("PATCH", `/api/whitelist/${editId}`, { domain: editDomain.trim() }); }}>
                <Input aria-label="Domain whitelist yang diubah" mono value={editDomain} onChange={(event) => setEditDomain(event.target.value)} disabled={readOnly || busy} />
                <Button type="submit" variant="primary" disabled={readOnly || busy || !editDomain.trim()} loading={busy}><Save size={15} /> Simpan</Button>
                <Button type="button" variant="ghost" onClick={() => setEditId(null)}>Batal</Button>
              </form>
            </div>
          )}
        </CardBody>
      </Card>
      <div className="note-row"><span aria-hidden="true">ⓘ</span><p>Whitelist memiliki prioritas lebih tinggi daripada blacklist lokal maupun CDB Komdigi. Jika ada konflik, domain tetap diizinkan dan konflik ditampilkan pada tabel.</p></div>
      <BulkPasteDialog open={bulkOpen} onClose={() => setBulkOpen(false)} onSubmit={(text) => void submitBulk(text)} title="Tempel massal ke whitelist" description="Tempel satu domain per baris. Baris invalid ditampilkan per nomor baris; duplikat dilewati." existingValues={entries.map((entry) => entry.domain)} busy={bulkBusy} />
    </div>
  );
}
