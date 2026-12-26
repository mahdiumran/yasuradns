import { useMemo, useState } from "react";
import { Pencil, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import { invalidateConfig, queryKeys, useCreateHost, useDeleteHost, useHosts, useUpdateHost } from "../lib/queries";
import type { Host, HostsResponse } from "../lib/types";
import { useAuth } from "../lib/auth";
import { isIPAddress } from "../lib/types";
import { normalizeHostName, previewHosts, validateHostName } from "../components/dns/utils";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";

interface HostForm { ip: string; namesText: string; note: string; }
const emptyForm: HostForm = { ip: "", namesText: "", note: "" };

export function HostsPage() {
  const qc = useQueryClient();
  const query = useHosts();
  const create = useCreateHost();
  const update = useUpdateHost();
  const remove = useDeleteHost();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [form, setForm] = useState<HostForm>(emptyForm);
  const [editId, setEditId] = useState<number | null>(null);
  const [familyTab, setFamilyTab] = useState<"all" | "v4" | "v6">("all");
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const hosts = query.data?.hosts ?? [];
  const revision = query.data?.draft_revision ?? 0;
  const names = form.namesText.split(/[\n,]+/).map((name) => name.trim()).filter(Boolean);
  const validation = useMemo(() => {
    const errors: string[] = [];
    const family = isIPAddress(form.ip);
    if (!form.ip.trim()) errors.push("Alamat IP wajib diisi.");
    else if (!family) errors.push("Alamat IP tidak valid.");
    if (!names.length) errors.push("Tambahkan minimal satu nama host.");
    const seen = new Set<string>();
    for (const raw of names) {
      const message = validateHostName(raw);
      if (message) errors.push(`${raw}: ${message}`);
      const normalized = normalizeHostName(raw);
      if (seen.has(normalized)) errors.push(`${raw}: nama duplikat pada formulir.`);
      seen.add(normalized);
      const duplicate = hosts.find((host) => host.id !== editId && host.names.some((name) => normalizeHostName(name) === normalized));
      if (duplicate) errors.push(`${raw}: nama sudah digunakan oleh ${duplicate.ip}.`);
    }
    return errors;
  }, [form.ip, form.namesText, hosts, editId]);
  const visibleHosts = hosts.filter((host) => familyTab === "all" || host.family === familyTab || (host.family === undefined && isIPAddress(host.ip) === Number(familyTab === "v4" ? 4 : 6)));
  const preview = previewHosts([...hosts.filter((host) => host.id !== editId), ...(form.ip.trim() && names.length ? [{ ip: form.ip, names }] : [])]);

  const reload = async () => {
    setError("");
    try {
      const data = await api<HostsResponse>("/api/hosts");
      qc.setQueryData(queryKeys.hosts, data); setStale(false); setForm(emptyForm); setEditId(null);
    } catch (err) { setError(err instanceof Error ? err.message : "Gagal memuat ulang hosts"); }
  };
  const startEdit = (host: Host) => { setEditId(host.id); setForm({ ip: host.ip, namesText: host.names.join("\n"), note: host.note ?? "" }); setError(""); };
  const reset = () => { setForm(emptyForm); setEditId(null); setError(""); };
  const saveForm = async () => {
    if (readOnly || validation.length) return;
    setBusy(true); setError("");
    try {
      const payload = { ip: form.ip.trim(), names: names.map(normalizeHostName), note: form.note.trim() };
      const response = editId === null ? await create.mutateAsync({ draftRevision: revision, ...payload }) : await update.mutateAsync({ id: editId, draftRevision: revision, ...payload });
      qc.setQueryData(queryKeys.hosts, response); await invalidateConfig(qc); reset(); toast.success("Perubahan hosts disimpan ke draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "stale_draft") { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menyimpan."); }
      else setError(err instanceof Error ? err.message : "Gagal menyimpan host");
    } finally { setBusy(false); }
  };
  const deleteHost = async (host: Host) => {
    if (readOnly || !window.confirm(`Hapus mapping ${host.ip}?`)) return;
    setError("");
    try { const response = await remove.mutateAsync({ id: host.id, draftRevision: revision }); qc.setQueryData(queryKeys.hosts, response); await invalidateConfig(qc); toast.success("Host dihapus dari draft"); }
    catch (err) { if (err instanceof ApiError && err.code === "stale_draft") { setStale(true); setError("Draft berubah. Muat ulang sebelum menghapus."); } else setError(err instanceof Error ? err.message : "Gagal menghapus host"); }
  };
  const mutationBusy = create.isPending || update.isPending || remove.isPending;
  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Hosts</h1></div></div><Spinner label="Memuat hosts..." /></div>;
  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Hosts</h1><p className="page-description">Mapping alamat IP lokal ke satu atau beberapa hostname. Nama host hanya menerima hostname, bukan URL.</p></div></div>
      {query.isError && <div className="alert alert-critical" role="alert">Gagal memuat hosts: {(query.error as Error).message}</div>}
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} aria-hidden="true" /><div className="alert-content-row"><div><strong>Draft usang</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      <Card><CardHeader title={editId === null ? "Tambah mapping host" : "Ubah mapping host"} description={`Draft revisi ${revision}. Alamat IPv4 menghasilkan record A; IPv6 menghasilkan AAAA.`} action={editId !== null ? <Button size="sm" variant="ghost" onClick={reset}>Batal edit</Button> : undefined} /><CardBody>
        <div className="dns-form-grid"><div><label className="label" htmlFor="host-ip">Alamat IP</label><Input id="host-ip" mono placeholder="192.0.2.20 atau 2001:db8::20" value={form.ip} disabled={readOnly || mutationBusy} onChange={(event) => setForm((current) => ({ ...current, ip: event.target.value }))} /></div><div><label className="label" htmlFor="host-names">Nama host (baris atau koma)</label><textarea id="host-names" className="input dns-textarea mono" rows={4} placeholder="nas.example.id\nbackup.example.id" value={form.namesText} disabled={readOnly || mutationBusy} onChange={(event) => setForm((current) => ({ ...current, namesText: event.target.value }))} /></div><div><label className="label" htmlFor="host-note">Catatan</label><Input id="host-note" placeholder="Opsional" value={form.note} disabled={readOnly || mutationBusy} onChange={(event) => setForm((current) => ({ ...current, note: event.target.value }))} /></div></div>
        {validation.length > 0 && <ul className="dns-validation-list" aria-label="Kesalahan validasi">{validation.map((item) => <li key={item}>{item}</li>)}</ul>}
        <div className="dns-form-actions"><Button variant="primary" onClick={() => void saveForm()} disabled={readOnly || mutationBusy || validation.length > 0} loading={mutationBusy}><Save size={15} aria-hidden="true" /> Simpan ke draft</Button></div>
      </CardBody></Card>
      <Card><CardHeader title="Hostname yang terdaftar" description={`${hosts.length} mapping · draft revisi ${revision}${readOnly ? " · hanya baca" : ""}`} /><CardBody>
        <div className="dns-tabs" role="group" aria-label="Filter family host">{(["all", "v4", "v6"] as const).map((tab) => <button type="button" key={tab} className={familyTab === tab ? "dns-tab active" : "dns-tab"} aria-pressed={familyTab === tab} onClick={() => setFamilyTab(tab)}>{tab === "all" ? "Semua" : tab === "v4" ? "IPv4" : "IPv6"}</button>)}</div>
        {visibleHosts.length === 0 ? <div className="empty-state"><p>{hosts.length === 0 ? "Belum ada mapping host." : "Tidak ada host pada family ini."}</p><span className="hint">Tambahkan mapping IP dan hostname di atas.</span></div> : <Table aria-label="Daftar hosts"><thead><tr><th>Alamat IP</th><th>Nama host</th><th>Family</th><th>Catatan</th><th>Aksi</th></tr></thead><tbody>{visibleHosts.map((host) => { const family = host.family ?? (isIPAddress(host.ip) === 4 ? "v4" : "v6"); return <tr key={host.id}><td><code>{host.ip}</code></td><td><div className="dns-host-names">{host.names.map((name) => <code key={name}>{name}</code>)}</div></td><td><span className="badge badge-info">IPv{family === "v4" ? "4" : "6"}</span></td><td>{host.note || <span className="hint">—</span>}</td><td><div className="inline-actions"><button type="button" className="icon-btn" aria-label={`Ubah ${host.ip}`} disabled={readOnly || mutationBusy} onClick={() => startEdit(host)}><Pencil size={15} /></button><button type="button" className="icon-btn danger" aria-label={`Hapus ${host.ip}`} disabled={readOnly || mutationBusy} onClick={() => void deleteHost(host)}><Trash2 size={15} /></button></div></td></tr>; })}</tbody></Table>}
      </CardBody></Card>
      <Card><CardHeader title="Pratinjau local-data" description="Record yang akan dihasilkan dari hosts draft dan formulir saat ini." action={<Button size="sm" onClick={() => { setForm(emptyForm); setEditId(null); setForm({ ip: "", namesText: "", note: "" }); }}> <Plus size={13} aria-hidden="true" /> Mapping baru</Button>} /><CardBody><pre className="dns-preview-code">{preview}</pre></CardBody></Card>
    </div>
  );
}
