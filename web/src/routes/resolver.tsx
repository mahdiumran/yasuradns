import { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Info, Plus, RefreshCw, Save, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { api, ApiError } from "../lib/api";
import { invalidateConfig, queryKeys, useResolvers, useSaveResolvers } from "../lib/queries";
import type { ResolversResponse } from "../lib/types";
import { useAuth } from "../lib/auth";
import type { OptionsResponse } from "../components/dns/optionsTypes";
import { isEnabled } from "../components/dns/optionsUtils";
import { parseResolverAddr, previewResolvers } from "../components/dns/utils";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { Table } from "../components/ui/table";

interface ResolverRow { key: string; addr: string; }
// Same as SmartDNSAddr and the forward-zone written by internal/render/smartdns.go.
const SMARTDNS_ADDR = "127.0.0.1:6053";
const SMARTDNS_PREVIEW = `forward-zone:\n    name: "."\n    forward-first: yes\n    forward-tcp-upstream: yes\n    forward-addr: "127.0.0.1@6053"`;
let sequence = 0;
const rowKey = () => `resolver-${Date.now()}-${++sequence}`;

export function ResolverPage() {
  const qc = useQueryClient();
  const query = useResolvers();
  const save = useSaveResolvers();
  const options = useQuery({ queryKey: ["dns", "resolver-options"], queryFn: () => api<OptionsResponse>("/api/options"), refetchOnMount: "always" }).data?.options;
  const viaSmartDNS = isEnabled(options?.smartdns_enabled) && options?.smartdns_mode === "all";
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [rows, setRows] = useState<ResolverRow[]>([]);
  const [hydrated, setHydrated] = useState(false);
  const [revision, setRevision] = useState<number | null>(null);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!query.data || hydrated) return;
    setRows(query.data.resolvers.map((resolver) => ({ key: rowKey(), addr: resolver.addr })));
    setRevision(query.data.draft_revision);
    setHydrated(true);
  }, [query.data, hydrated]);

  const validation = useMemo(() => {
    const errors = new Map<string, string>();
    const seen = new Set<string>();
    rows.forEach((row) => {
      const parsed = parseResolverAddr(row.addr);
      if (!parsed.ok) errors.set(row.key, parsed.error);
      else if (seen.has(parsed.key)) errors.set(row.key, "Resolver duplikat");
      else seen.add(parsed.key);
    });
    return { errors, invalid: errors.size > 0 };
  }, [rows]);

  const update = (key: string, addr: string) => { setRows((current) => current.map((row) => row.key === key ? { ...row, addr } : row)); setDirty(true); setStale(false); setError(""); };
  const move = (index: number, delta: number) => {
    setRows((current) => {
      const target = index + delta;
      if (target < 0 || target >= current.length) return current;
      const next = [...current];
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });
    setDirty(true); setStale(false);
  };
  const reload = async () => {
    setError("");
    try {
      const data = await api<ResolversResponse>("/api/resolvers");
      qc.setQueryData(queryKeys.resolvers, data);
      setRows(data.resolvers.map((resolver) => ({ key: rowKey(), addr: resolver.addr })));
      setRevision(data.draft_revision); setDirty(false); setStale(false);
    } catch (err) { setError(err instanceof Error ? err.message : "Gagal memuat resolver terbaru"); }
  };
  const handleSave = async () => {
    if (readOnly || revision === null || validation.invalid) return;
    setBusy(true); setError("");
    try {
      const data = await save.mutateAsync({ draftRevision: revision, resolvers: rows.map((row) => ({ addr: row.addr.trim() })) });
      qc.setQueryData(queryKeys.resolvers, data); await invalidateConfig(qc);
      setRevision(data.draft_revision); setRows(data.resolvers.map((resolver) => ({ key: rowKey(), addr: resolver.addr })));
      setDirty(false); setStale(false); toast.success("Urutan resolver disimpan ke draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "stale_draft") { setStale(true); setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menyimpan."); }
      else setError(err instanceof Error ? err.message : "Gagal menyimpan resolver");
    } finally { setBusy(false); }
  };
  const preview = viaSmartDNS ? SMARTDNS_PREVIEW : previewResolvers(rows.map((row) => row.addr));
  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Resolver</h1></div></div><Spinner label="Memuat resolver induk..." /></div>;
  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Resolver induk</h1><p className="page-description">Resolver induk dipakai ketika tidak ada forwarder zone yang cocok, sebagai jalur upstream untuk recursion.</p></div><div className="page-header-actions"><Button onClick={() => { setRows((current) => [...current, { key: rowKey(), addr: "" }]); setDirty(true); setStale(false); }} disabled={readOnly || viaSmartDNS}><Plus size={15} aria-hidden="true" /> Tambah resolver</Button><Button variant="primary" onClick={() => void handleSave()} disabled={readOnly || !dirty || validation.invalid || busy} loading={busy}><Save size={15} aria-hidden="true" /> Simpan draft</Button></div></div>
      {query.isError && <div className="alert alert-critical" role="alert">Gagal memuat resolver: {(query.error as Error).message}</div>}
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={17} aria-hidden="true" /><div className="alert-content-row"><div><strong>Draft usang</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      {viaSmartDNS && rows.length > 0 && <div className="alert alert-warning" role="alert">SmartDNS sudah menangani semua domain. Hapus resolver lain di bawah ini, atau ubah pemakaian SmartDNS, sebelum menerapkan.</div>}
      <Card><CardHeader title="Urutan resolver induk" description={`Urutan dari atas ke bawah · draft revisi ${revision ?? query.data?.draft_revision ?? "—"}${readOnly ? " · hanya baca" : ""}`} /><CardBody className="card-body-flush">
        {rows.length === 0 && !viaSmartDNS ? <div className="empty-state"><p>Belum ada resolver induk.</p><span className="hint">Tambahkan alamat untuk jalur recursion eksternal.</span></div> : <Table aria-label="Daftar resolver induk"><thead><tr><th style={{ width: 70 }}>Prioritas</th><th>Alamat IP / port</th><th style={{ width: 140 }}>Urutan</th><th style={{ width: 75 }}>Aksi</th></tr></thead><tbody>{viaSmartDNS && <tr><td>—</td><td><code className="mono">{SMARTDNS_ADDR}</code> <Badge tone="success">SmartDNS</Badge></td><td colSpan={2}><Link to="/smartdns">Atur di menu SmartDNS</Link></td></tr>}{rows.map((row, index) => <tr key={row.key}><td>{index + 1}</td><td><Input aria-label={`Resolver ${index + 1}`} mono placeholder="1.1.1.1:53" value={row.addr} invalid={Boolean(validation.errors.get(row.key))} disabled={readOnly} onChange={(event) => update(row.key, event.target.value)} />{validation.errors.get(row.key) && <div className="field-error">{validation.errors.get(row.key)}</div>}</td><td><div className="inline-actions"><Button size="sm" aria-label={`Naikkan resolver ${index + 1}`} disabled={readOnly || index === 0} onClick={() => move(index, -1)}><ArrowUp size={14} aria-hidden="true" /> Naik</Button><Button size="sm" aria-label={`Turunkan resolver ${index + 1}`} disabled={readOnly || index === rows.length - 1} onClick={() => move(index, 1)}><ArrowDown size={14} aria-hidden="true" /> Turun</Button></div></td><td><button type="button" className="icon-btn danger" aria-label={`Hapus resolver ${index + 1}`} disabled={readOnly} onClick={() => { setRows((current) => current.filter((item) => item.key !== row.key)); setDirty(true); setStale(false); }}><Trash2 size={15} /></button></td></tr>)}</tbody></Table>}
      </CardBody></Card>
      <Card><CardHeader title="Pratinjau forward-zone root" description="Urutan alamat dipertahankan persis seperti daftar di atas." /><CardBody><pre className="dns-preview-code">{preview}</pre></CardBody></Card>
      <div className="note-row"><Info size={16} aria-hidden="true" /><p>Parent resolver hanya menangani query yang tidak memiliki forwarder zone spesifik. Perubahan ini disimpan ke draft; aktif setelah diterapkan melalui pending tray.</p></div>
    </div>
  );
}
