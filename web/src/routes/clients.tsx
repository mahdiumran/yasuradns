import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Info, Plus, RefreshCw, Save, ShieldAlert, X } from "lucide-react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import { queryKeys, useClients, useSaveClients } from "../lib/queries";
import { isIPAddress, type ClientsResponse } from "../lib/types";
import { useAuth } from "../lib/auth";
import { ClientTable, type ClientDraftRow } from "../components/dns/ClientTable";
import { parseCIDR, isLoopbackCIDR, cidrOverlaps, ipToBigInt, operatorCoverage } from "../components/dns/utils";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Badge } from "../components/ui/badge";
import { Dialog } from "../components/ui/dialog";
import { Spinner } from "../components/ui/spinner";

let rowSequence = 0;
function makeKey(): string {
  rowSequence += 1;
  return `client-${Date.now()}-${rowSequence}`;
}

function familyOfCIDR(value: string): 4 | 6 | 0 {
  const ip = value.trim().split("/")[0];
  return isIPAddress(ip);
}

export function ClientsPage() {
  const queryClient = useQueryClient();
  const query = useClients();
  const save = useSaveClients();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [rows, setRows] = useState<ClientDraftRow[]>([]);
  const [revision, setRevision] = useState<number | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [bulkOpen, setBulkOpen] = useState(false);
  const [error, setError] = useState("");
  const [stale, setStale] = useState(false);
  const [lockoutIP, setLockoutIP] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const hydrated = useRef(false);

  const hydrate = useCallback((data: ClientsResponse) => {
    setRows(data.clients.map((item) => ({ key: makeKey(), cidr: item.cidr, note: item.note ?? "" })));
    setRevision(data.draft_revision);
    setLoaded(true);
    setDirty(false);
    setStale(false);
    setError("");
    setLockoutIP("");
    setConfirmation("");
    hydrated.current = true;
  }, []);

  useEffect(() => {
    if (query.data && !loaded) hydrate(query.data);
  }, [query.data, loaded, hydrate]);

  const validation = useMemo(() => {
    const errors = new Map<string, string>();
    const parsed = rows.map((row) => ({ row, cidr: parseCIDR(row.cidr) }));
    const valid = parsed.filter((item) => item.cidr !== null);
    for (let i = 0; i < parsed.length; i += 1) {
      const { row, cidr } = parsed[i];
      if (!row.cidr.trim()) errors.set(row.key, "CIDR wajib diisi");
      else if (!cidr) errors.set(row.key, "CIDR tidak valid (contoh: 10.20.0.0/16)");
      else if (isLoopbackCIDR(cidr)) errors.set(row.key, "Loopback dikelola otomatis dan tidak dapat diubah");
      else {
        for (let j = 0; j < i; j += 1) {
          const other = parsed[j].cidr;
          if (other && (cidr.key === other.key || cidrOverlaps(cidr, other))) {
            errors.set(row.key, cidr.key === other.key ? "CIDR duplikat" : "CIDR tumpang tindih");
            break;
          }
        }
      }
    }
    return { errors, invalid: errors.size > 0, valid };
  }, [rows]);

  const markDirty = () => {
    setDirty(true);
    setStale(false);
    setError("");
  };

  const updateRow = (key: string, patch: Partial<ClientDraftRow>) => {
    setRows((current) => current.map((row) => (row.key === key ? { ...row, ...patch } : row)));
    markDirty();
  };

  const addRows = (values: string[]) => {
    const additions = values.filter((value) => value.trim()).map((value) => ({ key: makeKey(), cidr: value.trim(), note: "" }));
    if (!additions.length) return;
    setRows((current) => [...current, ...additions]);
    setBulkText("");
    setBulkOpen(false);
    markDirty();
  };

  const reload = async () => {
    setError("");
    try {
      const data = await api<ClientsResponse>("/api/clients");
      queryClient.setQueryData(queryKeys.clients, data);
      hydrate(data);
      toast.info("Data terbaru dimuat");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat ulang clients");
    }
  };

  const handleSave = async (lockoutConfirmation?: string) => {
    if (revision === null || validation.invalid || readOnly) return;
    setError("");
    setBusy(true);
    try {
      const response = await save.mutateAsync({
        draftRevision: revision,
        clients: rows.map(({ cidr, note }) => ({ cidr: cidr.trim(), ...(note.trim() ? { note: note.trim() } : {}) })),
        ...(lockoutConfirmation ? { lockoutConfirmation } : {}),
      });
      hydrate(response);
      toast.success("Perubahan disimpan ke draft");
    } catch (err) {
      if (err instanceof ApiError && err.code === "lockout_confirmation_required") {
        setLockoutIP(String(err.extra.operator_ip ?? ""));
        setConfirmation("");
      } else if (err instanceof ApiError && err.code === "stale_draft") {
        setStale(true);
        setError("Draft berubah di sesi atau tab lain. Muat ulang sebelum menyimpan lagi.");
      } else if (err instanceof ApiError && err.code === "validation_error") {
        setError(`${err.message}${err.extra.value ? `: ${String(err.extra.value)}` : ""}`);
      } else setError(err instanceof Error ? err.message : "Gagal menyimpan clients");
    } finally {
      setBusy(false);
    }
  };

  const loopback = query.data?.loopback ?? [
    { cidr: "127.0.0.0/8", family: "v4" },
    { cidr: "::1/128", family: "v6" },
  ];
  const ipv4Rows = rows.filter((row) => familyOfCIDR(row.cidr) !== 6);
  const ipv6Rows = rows.filter((row) => familyOfCIDR(row.cidr) === 6);
  const v4Loop = loopback.filter((item) => item.family === "v4");
  const v6Loop = loopback.filter((item) => item.family === "v6");
  const operatorIP = query.data?.operator_ip ?? "—";
  // Mirrors the server's PUT rule: a non-loopback operator IP not covered by the draft rows needs confirmation.
  const willLockOut = ipToBigInt(operatorIP) !== null && !operatorCoverage(rows, operatorIP).covered;

  if (query.isLoading && !query.data) return <div className="page-stack"><div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Clients</h1></div></div><Spinner label="Memuat daftar clients..." /></div>;
  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Jaringan</p><h1>Clients</h1><p className="page-description">Kelola CIDR yang diizinkan oleh nftables. Loopback selalu disertakan; semua perubahan masuk ke draft sebelum diterapkan.</p></div><div className="page-header-actions"><Button onClick={() => { setBulkText(""); setBulkOpen(true); }} disabled={readOnly}><Plus size={15} aria-hidden="true" /> Tempel massal</Button><Button onClick={() => { setRows((current) => [...current, { key: makeKey(), cidr: "", note: "" }]); markDirty(); }} disabled={readOnly}><Plus size={15} aria-hidden="true" /> Tambah CIDR</Button><Button variant="primary" onClick={() => void handleSave()} loading={busy} disabled={readOnly || !dirty || validation.invalid || busy}><Save size={15} aria-hidden="true" /> Simpan draft</Button></div></div>
      {query.isError && <div className="alert alert-critical" role="alert">Gagal memuat clients: {(query.error as Error).message}</div>}
      {stale && <div className="alert alert-warning" role="alert"><RefreshCw size={18} aria-hidden="true" /><div className="alert-content-row"><div><strong>Draft berubah</strong><p>{error}</p></div><Button size="sm" onClick={() => void reload()}>Muat ulang</Button></div></div>}
      {error && !stale && <div className="alert alert-critical" role="alert">{error}</div>}
      <Card><CardHeader title="Status koneksi operator" description="Alamat sumber yang terdeteksi untuk sesi ini." /><CardBody><div className="dns-client-status"><span><span className="kv-label">Alamat operator</span><code>{operatorIP}</code></span><span><span className="kv-label">Akses setelah simpan</span><strong>{willLockOut ? "Memerlukan konfirmasi lockout" : "Tetap diizinkan"}</strong></span>{query.data?.would_exclude && <Badge tone="warning"><ShieldAlert size={13} aria-hidden="true" /> IP tidak tercakup draft server</Badge>}</div></CardBody></Card>
      <ClientTable title="IPv4" rows={ipv4Rows} errors={validation.errors} readOnly={readOnly} onChange={updateRow} onRemove={(key) => { setRows((current) => current.filter((row) => row.key !== key)); markDirty(); }} />
      <ClientTable title="IPv6" rows={ipv6Rows} errors={validation.errors} readOnly={readOnly} onChange={updateRow} onRemove={(key) => { setRows((current) => current.filter((row) => row.key !== key)); markDirty(); }} />
      <ClientTable title="Loopback IPv4" clients={v4Loop} loopback />
      <ClientTable title="Loopback IPv6" clients={v6Loop} loopback />
      <div className="note-row"><Info size={16} aria-hidden="true" /><p>Loopback <code>127.0.0.0/8</code> dan <code>::1/128</code> dikelola sistem dan tidak dapat dihapus. Saat diterapkan, helper memverifikasi tabel dan set nftables <code>yasuradns_dns</code> terhadap state kernel.</p></div>
      <Dialog open={Boolean(lockoutIP)} onClose={() => setLockoutIP("")} title="Konfirmasi risiko lockout" description="Draft baru tidak mengizinkan alamat operator saat ini. Menyimpan tetap diizinkan hanya setelah mengetik alamat IP dengan tepat." footer={<><Button variant="ghost" onClick={() => setLockoutIP("")}>Batal</Button><Button variant="danger" disabled={confirmation !== lockoutIP || busy} loading={busy} onClick={() => void handleSave(confirmation)}>Simpan dengan risiko lockout</Button></>}>
        <div className="alert alert-critical"><ShieldAlert size={18} aria-hidden="true" /><div><strong>Akses panel mungkin terputus</strong><p>Alamat operator yang harus dikonfirmasi: <code>{lockoutIP}</code></p></div></div>
        <label className="label" htmlFor="client-lockout-confirmation">Ketik alamat IP operator</label><Input id="client-lockout-confirmation" mono value={confirmation} onChange={(event) => setConfirmation(event.target.value)} placeholder={lockoutIP} autoComplete="off" />
      </Dialog>
      <Dialog open={bulkOpen} onClose={() => setBulkOpen(false)} title="Tempel CIDR massal" description="Satu CIDR per baris atau dipisahkan koma. Entri loopback ditolak dan tidak dapat ditambahkan." footer={<><Button variant="ghost" onClick={() => setBulkOpen(false)}>Batal</Button><Button variant="primary" onClick={() => addRows(bulkText.split(/[\n,]+/))} disabled={!bulkText.trim()}>Tambah CIDR</Button></>}>
        <label className="label" htmlFor="clients-bulk">Daftar CIDR</label><textarea id="clients-bulk" className="input bulk-textarea mono" rows={8} value={bulkText} onChange={(event) => setBulkText(event.target.value)} placeholder="10.10.0.0/16\n2001:db8::/48" />
      </Dialog>
    </div>
  );
}
