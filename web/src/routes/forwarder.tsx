import { useMemo, useState } from "react";
import { Info, Pencil, Plus, RefreshCw, Save, Trash2, Waypoints } from "lucide-react";
import { toast } from "sonner";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { api, ApiError } from "../lib/api";
import { invalidateConfig, queryKeys, useCreateForwarder, useDeleteForwarder, useForwarders, useTestUpstream, useUpdateForwarder } from "../lib/queries";
import type { Forwarder, ForwardersResponse, ForwarderTestResult } from "../lib/types";
import { useAuth } from "../lib/auth";
import type { OptionsResponse } from "../components/dns/optionsTypes";
import { SMARTDNS_ADDR, smartDNSZones } from "../components/dns/optionsUtils";
import { normalizeZoneName, parseUpstream, previewForwarderZone, validateZoneName } from "../components/dns/utils";
import { Button } from "../components/ui/button";
import { Badge } from "../components/ui/badge";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";

interface ForwarderForm { name: string; upstreamText: string; note: string; }
const emptyForm: ForwarderForm = { name: "", upstreamText: "", note: "" };

export function ForwarderPage() {
  const qc = useQueryClient();
  const query = useForwarders();
  const options = useQuery({ queryKey: ["dns", "resolver-options"], queryFn: () => api<OptionsResponse>("/api/options"), refetchOnMount: "always" }).data?.options;
  const viaSmartDNS = useMemo(() => smartDNSZones(options), [options]);
  const create = useCreateForwarder();
  const update = useUpdateForwarder();
  const remove = useDeleteForwarder();
  const test = useTestUpstream();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [form, setForm] = useState<ForwarderForm>(emptyForm);
  const [editId, setEditId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ForwarderTestResult | string>>({});
  const [testing, setTesting] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [reloadBusy, setReloadBusy] = useState(false);
  const zones = query.data?.forwarders ?? [];
  const revision = query.data?.draft_revision ?? 0;
  const upstreams = form.upstreamText.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean);
  const validation = useMemo(() => {
    const errors: string[] = [];
    const zoneError = validateZoneName(form.name);
    if (zoneError) errors.push(zoneError);
    if (!upstreams.length) errors.push("Tambahkan minimal satu upstream.");
    const normalized = normalizeZoneName(form.name);
    if (normalized && zones.some((zone) => normalizeZoneName(zone.name) === normalized && zone.id !== editId)) errors.push("Zone duplikat sudah ada.");
    if (viaSmartDNS.includes(normalized)) errors.push("Zone ini sudah ditangani SmartDNS. Hapus dulu dari menu SmartDNS.");
    const seen = new Set<string>();
    for (const value of upstreams) {
      const parsed = parseUpstream(value);
      if (!parsed.ok) errors.push(`${value}: ${parsed.error}`);
      else if (seen.has(parsed.key)) errors.push(`${value}: upstream duplikat`);
      else seen.add(parsed.key);
    }
    return errors;
  }, [form.name, form.upstreamText, zones, editId, viaSmartDNS]);

  const reload = async () => {
    setReloadBusy(true); setError("");
    try {
      const data = await api<ForwardersResponse>("/api/forwarders");
      qc.setQueryData(queryKeys.forwarders, data);
      setStale(false); setForm(emptyForm); setEditId(null);
      toast.info("Data forwarder terbaru dimuat");
    } catch (err) { setError(err instanceof Error ? err.message : "Gagal memuat ulang forwarder"); }
    finally { setReloadBusy(false); }
  };

  const resetForm = () => { setForm(emptyForm); setEditId(null); setError(""); };
  const edit = (item: Forwarder) => {
    setEditId(item.id);
    setForm({ name: item.name, upstreamText: item.upstreams.join("\n"), note: item.note ?? "" });
    setError("");
  };
  const saveForm = async () => {
    if (readOnly || validation.length) return;
    setError(""); setStale(false);
    try {
      const payload = { name: form.name.trim(), upstreams, note: form.note.trim() };
      const response = editId === null
        ? await create.mutateAsync({ draftRevision: revision, ...payload })
        : await update.mutateAsync({ id: editId, draftRevision: revision, ...payload });
      qc.setQueryData(queryKeys.forwarders, response);
      await invalidateConfig(qc);
      resetForm(); toast.success("Perubahan disimpan ke draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "stale_draft") { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menyimpan."); }
      else setError(err instanceof Error ? err.message : "Gagal menyimpan forwarder");
    }
  };
  const deleteZone = async (zone: Forwarder) => {
    if (readOnly || !window.confirm(`Hapus forwarder ${zone.name}?`)) return;
    setError("");
    try {
      const response = await remove.mutateAsync({ id: zone.id, draftRevision: revision });
      qc.setQueryData(queryKeys.forwarders, response);
      await invalidateConfig(qc); toast.success("Forwarder dihapus dari draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "stale_draft") { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menghapus."); }
      else setError(err instanceof Error ? err.message : "Gagal menghapus forwarder");
    }
  };
  const testOne = async (upstream: string) => {
    setTesting(upstream); setTestResults((current) => ({ ...current, [upstream]: "Memeriksa…" }));
    try {
      const result = await test.mutateAsync(upstream);
      setTestResults((current) => ({ ...current, [upstream]: result }));
    }
    catch (err) { setTestResults((current) => ({ ...current, [upstream]: err instanceof Error ? err.message : "Uji upstream gagal" })); }
    finally { setTesting(null); }
  };
  const preview = previewForwarderZone({ name: form.name, upstreams });
  const busy = create.isPending || update.isPending || remove.isPending;

  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Forwarder</h1></div></div><Spinner label="Memuat forwarder..." /></div>;
  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Forwarder</h1><p className="page-description">Tentukan zone DNS yang dikirim ke upstream tertentu. Forwarder zone yang cocok akan mengesampingkan jalur recursion umum.</p></div></div>
      {query.isError && <div className="alert alert-critical" role="alert">Gagal memuat forwarder: {(query.error as Error).message}</div>}
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} aria-hidden="true" /><div className="alert-content-row"><div><strong>Draft usang</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()} loading={reloadBusy}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      <Card>
        <CardHeader title={editId === null ? "Tambah forwarder zone" : "Ubah forwarder zone"} description={`Simpan perubahan ke draft revisi ${revision}.`} action={editId !== null ? <Button size="sm" variant="ghost" onClick={resetForm}>Batal edit</Button> : undefined} />
        <CardBody>
          <div className="dns-form-grid">
            <div><label className="label" htmlFor="forwarder-name">Zone</label><Input id="forwarder-name" mono placeholder="example.id" value={form.name} disabled={readOnly || busy} onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))} /><span className="hint">Domain zone; titik akhir opsional.</span></div>
            <div><label className="label" htmlFor="forwarder-upstreams">Upstream (satu per baris atau koma)</label><textarea id="forwarder-upstreams" className="input dns-textarea mono" rows={4} placeholder={"192.0.2.53\n1.1.1.1:53\ntls://9.9.9.9:853"} value={form.upstreamText} disabled={readOnly || busy} onChange={(event) => setForm((current) => ({ ...current, upstreamText: event.target.value }))} /><span className="hint">Format ip:port, contoh 1.1.1.1:53. Tanpa port berarti 53. DNS terenkripsi: tls://ip:853.</span></div>
            <div><label className="label" htmlFor="forwarder-note">Catatan</label><Input id="forwarder-note" placeholder="Opsional" value={form.note} disabled={readOnly || busy} onChange={(event) => setForm((current) => ({ ...current, note: event.target.value }))} /></div>
          </div>
          {validation.length > 0 && <ul className="dns-validation-list" aria-label="Kesalahan validasi">{validation.map((item) => <li key={item}>{item}</li>)}</ul>}
          <div className="dns-form-actions"><Button variant="primary" onClick={() => void saveForm()} disabled={readOnly || busy || validation.length > 0} loading={busy}><Save size={15} aria-hidden="true" /> Simpan ke draft</Button></div>
          <div className="dns-preview"><div className="dns-preview-title"><strong>Pratinjau konfigurasi</strong><span className="hint">Dihasilkan dari input saat ini</span></div><pre>{preview.length ? preview.join("\n") : "# Lengkapi zone dan upstream yang valid."}</pre></div>
        </CardBody>
      </Card>
      <Card><CardHeader title="Forwarder yang dikonfigurasi" description={`${zones.length} zone${viaSmartDNS.length ? ` + ${viaSmartDNS.length} dari SmartDNS` : ""} · draft revisi ${revision}${readOnly ? " · hanya baca" : ""}`} /><CardBody className="card-body-flush">
        {zones.length + viaSmartDNS.length === 0 ? <div className="empty-state"><p>Belum ada forwarder zone.</p><span className="hint">Tambahkan zone di atas untuk merutekan permintaan DNS tertentu.</span></div> : <Table aria-label="Daftar forwarder"><thead><tr><th>Zone</th><th>Upstream</th><th>Catatan</th><th>Aksi</th></tr></thead><tbody>{viaSmartDNS.map((zone) => <tr key={`smartdns-${zone}`}><td><code>{zone}</code></td><td><code>{SMARTDNS_ADDR}</code> <Badge tone="success">SmartDNS</Badge></td><td colSpan={2}><Link to="/smartdns">Atur di menu SmartDNS</Link></td></tr>)}{zones.map((zone) => <tr key={zone.id}><td><code>{normalizeZoneName(zone.name)}</code></td><td><div className="dns-upstream-list">{zone.upstreams.map((upstream) => <div className="dns-upstream-row" key={upstream}><code>{upstream}</code><Button size="sm" onClick={() => void testOne(upstream)} disabled={readOnly || testing !== null} loading={testing === upstream}><Waypoints size={13} aria-hidden="true" /> Uji</Button>{testResults[upstream] && <span className={typeof testResults[upstream] === "string" || !(testResults[upstream] as ForwarderTestResult).ok ? "field-error" : "hint"}>{typeof testResults[upstream] === "string" ? testResults[upstream] : (testResults[upstream] as ForwarderTestResult).ok ? `Berhasil · ${(testResults[upstream] as ForwarderTestResult).latency_ms ?? "—"} ms${(testResults[upstream] as ForwarderTestResult).rcode ? ` · ${(testResults[upstream] as ForwarderTestResult).rcode}` : ""}` : (testResults[upstream] as ForwarderTestResult).error || "Uji gagal"}</span>}</div>)}</div></td><td>{zone.note || <span className="hint">—</span>}</td><td><div className="inline-actions"><button type="button" className="icon-btn" aria-label={`Ubah ${zone.name}`} disabled={readOnly || busy} onClick={() => edit(zone)}><Pencil size={15} /></button><button type="button" className="icon-btn danger" aria-label={`Hapus ${zone.name}`} disabled={readOnly || busy} onClick={() => void deleteZone(zone)}><Trash2 size={15} /></button></div></td></tr>)}</tbody></Table>}
      </CardBody></Card>
      <div className="note-row"><Info size={16} aria-hidden="true" /><p>Forwarder dengan zone paling spesifik yang cocok menang. Jika tidak ada forwarder yang cocok, resolver induk dan jalur recursion dipakai. Tombol “Uji” mengukur jawaban upstream dan melaporkan kegagalan apa adanya.</p></div>
    </div>
  );
}
